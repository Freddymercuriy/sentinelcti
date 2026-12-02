"""Image intake (task ``sentinel.media.intake``, media worker): fetch the image URLs of one kept item into the
quarantine volume.

1. Claim: the item's ``media_urls`` are emptied in the same transaction that reads them (a retried or duplicated
   task finds nothing left to fetch). Nothing is fetched when ``regional_settings.media.enabled`` is off, when the
   item was not kept (``relevant``, ``needs_review`` or ``published``), or when its source's connector is not
   ``telegram_web``, ``rss`` or
   ``html`` (no MTProto media, no onion images). The URLs are checked again against the source's current host set
   (``policy.candidate_urls``). A processing record (``media_analysis``, lawful basis: legitimate interests under
   the platform LIA) covers the fetch; its summary holds counts only.
2. Fetch, one URL at a time and outside any transaction, through ``app.regional.fetch.SourceFetcher`` pinned to the
   allowed image hosts (https only, SSRF check, same-host redirects, robots.txt, per-host spacing, no cookies) with
   a 5 MB cap. ``policy.check_file`` then demands JPEG, PNG or WebP by Content-Type *and* magic bytes, and no
   trailing data or appended archive.
3. Store: the sha256 of the bytes is the key. A known image is only linked to the item (its sha256 joins
   ``regional_items.media_sha256``; if that image showed personal data, the item goes to review now). A new one is
   written to ``incoming/<sha256>.<ext>`` (0600) and gets a ``queued`` row whose deadline is 7 days at most; after
   the commit ``sentinel.media.process`` is queued for it.

Stats are counters only; URLs and image bytes are never logged.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import logging
import uuid
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

import httpx
from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.http import ResponseTooLarge, outbound_client
from app.core.privacy import close_record, open_record, system_basis
from app.db import get_sessionmaker
from app.models import FeedSource, ProcessingRecord, RegionalItem, RegionalMedia, RetentionPolicy, utcnow
from app.models.regional import MAX_MEDIA
from app.regional import fetch as regional_fetch
from app.regional.media import policy, storage
from app.regional.registry import get_settings_row

logger = logging.getLogger(__name__)

KEPT_STATUSES = ("relevant", "needs_review", "published")
FETCH_TIMEOUT_SECONDS = 30.0
PERFORMER = "media-worker"


@dataclass(frozen=True)
class Fetched:
    sha256: str
    mime: str
    data: bytes


def enqueue_process(sha256s: Sequence[str]) -> None:
    """Queue ``sentinel.media.process`` per image (seam for tests: the test broker is unreachable)."""
    from app.workers.celery_app import celery_app

    for sha in sha256s:
        celery_app.send_task("sentinel.media.process", args=[sha])


async def file_ttl(session: AsyncSession) -> dt.timedelta:
    """The quarantine deadline: the ``regional_media_files`` policy, never more than 7 days."""
    days = await session.scalar(
        select(RetentionPolicy.retention_days).where(RetentionPolicy.data_class == "regional_media_files")
    )
    return min(policy.FILE_TTL, dt.timedelta(days=int(days))) if days else policy.FILE_TTL


async def flag_personal(session: AsyncSession, sha256: str, *, also: Sequence[uuid.UUID] = ()) -> int:
    """Send every kept item that carries ``sha256`` to review and mark it as holding personal data."""
    items = (
        await session.scalars(
            select(RegionalItem).where(
                or_(RegionalItem.media_sha256.contains([sha256]), RegionalItem.id.in_(list(also)))
            )
        )
    ).all()
    for item in items:
        item.contains_personal_data = True
        if item.status == "relevant":
            item.status = "needs_review"
    return len(items)


def _link(item: RegionalItem, sha256: str) -> None:
    current = list(item.media_sha256 or [])
    if sha256 not in current and len(current) < MAX_MEDIA:
        item.media_sha256 = [*current, sha256]


async def _fetch_all(
    urls: Sequence[str],
    *,
    source_key: str,
    allowed: frozenset[str],
    config: dict[str, Any],
    stats: Counter[str],
    client: httpx.AsyncClient | None,
    sleep: regional_fetch.Sleep | None,
    clock: regional_fetch.Clock | None,
) -> list[Fetched]:
    own_client = client is None
    http = client or outbound_client(timeout=FETCH_TIMEOUT_SECONDS)
    kwargs: dict[str, Any] = {}
    if sleep is not None:
        kwargs["sleep"] = sleep
    if clock is not None:
        kwargs["clock"] = clock
    fetcher = regional_fetch.SourceFetcher(
        client=http,
        source_key=source_key,
        allowed_hosts=allowed,
        interval=regional_fetch.interval_for(config),
        max_bytes=policy.MAX_IMAGE_BYTES,
        check_robots=True,
        **kwargs,
    )
    out: list[Fetched] = []
    try:
        for url in urls:
            try:
                response = await fetcher.get(url, accept=policy.ACCEPT)
            except ResponseTooLarge:
                stats["rejected_too_large"] += 1
                continue
            except regional_fetch.FetchPolicyError as exc:
                stats[f"fetch_{type(exc).__name__}"] += 1
                continue
            if response is None:
                stats["robots_disallowed"] += 1
                continue
            if response.status_code != 200:
                stats["fetch_not_ok"] += 1
                continue
            mime, problem = policy.check_file(response.content, response.headers.get("content-type"))
            if mime is None:
                stats[f"rejected_{problem}"] += 1
                continue
            stats["fetched"] += 1
            out.append(Fetched(hashlib.sha256(response.content).hexdigest(), mime, response.content))
    finally:
        if own_client:
            await http.aclose()
    return out


async def intake_item(
    item_id: uuid.UUID | str,
    *,
    client: httpx.AsyncClient | None = None,
    now: dt.datetime | None = None,
    sleep: regional_fetch.Sleep | None = None,
    clock: regional_fetch.Clock | None = None,
) -> dict[str, int]:
    item_id = uuid.UUID(str(item_id))
    maker = get_sessionmaker()
    now = now or utcnow()
    stats: Counter[str] = Counter()

    # 1. claim
    async with maker() as session:
        row = await get_settings_row(session)
        item = await session.scalar(
            select(RegionalItem).where(RegionalItem.id == item_id).with_for_update(skip_locked=True)
        )
        if item is None or not item.media_urls:
            return {"skipped": 1}
        if item.status == "new":
            return {"not_ready": 1}  # the pipeline queues the intake again once it has kept the item
        claimed = list(item.media_urls)
        item.media_urls = []
        if not policy.media_enabled(row):
            await session.commit()
            return {"media_disabled": 1}
        source = await session.get(FeedSource, item.source_id)
        if source is None or item.status not in KEPT_STATUSES or source.connector not in policy.MEDIA_CONNECTORS:
            await session.commit()
            return {"not_eligible": 1}
        config = dict(source.config or {})
        urls = policy.candidate_urls(source.connector, config, claimed)
        stats["urls_dropped"] += len(claimed) - len(urls)
        if not urls:
            await session.commit()
            return dict(stats) | {"no_urls": 1}
        record = await open_record(
            session,
            check_type="media_analysis",
            subject_type="feed_source",
            subject_ref=source.key,
            basis=system_basis("media_analysis"),
            performed_by_system=PERFORMER,
        )
        record_id, source_key, connector = record.id, source.key, source.connector
        await session.commit()

    # 2. fetch (no transaction open)
    fetched = await _fetch_all(
        urls,
        source_key=source_key,
        allowed=policy.allowed_image_hosts(connector, config),
        config=config,
        stats=stats,
        client=client,
        sleep=sleep,
        clock=clock,
    )

    # 3. store and link
    created: list[str] = []
    async with maker() as session:
        ttl = await file_ttl(session)
        item = await session.scalar(select(RegionalItem).where(RegionalItem.id == item_id).with_for_update())
        for image in dict((f.sha256, f) for f in fetched).values():
            if item is None:
                break
            existing = await session.get(RegionalMedia, image.sha256)
            if existing is None:
                rel = storage.relative(storage.INCOMING, image.sha256, policy.FORMATS[image.mime][1])
                storage.write_new(rel, image.data)
                inserted = await session.scalar(
                    pg_insert(RegionalMedia)
                    .values(
                        sha256=image.sha256,
                        item_id=item.id,
                        mime=image.mime,
                        stored_path=rel,
                        stored_until=now + ttl,
                        status="queued",
                        created_at=now,
                        updated_at=now,
                    )
                    .on_conflict_do_nothing()
                    .returning(RegionalMedia.sha256)
                )
                if inserted is not None:
                    created.append(image.sha256)
                    stats["queued"] += 1
                else:
                    stats["deduplicated"] += 1
            else:
                stats["deduplicated"] += 1
                if existing.contains_personal_data:
                    item.contains_personal_data = True
                    if item.status == "relevant":
                        item.status = "needs_review"
                    stats["personal_data_known"] += 1
            _link(item, image.sha256)
        open_rec = await session.get(ProcessingRecord, record_id)
        if open_rec is not None:
            failed = len(urls) - len(fetched)
            outcome: Literal["success", "partial", "failed"] = (
                "success" if not failed else ("partial" if fetched else "failed")
            )
            await close_record(session, open_rec, outcome=outcome, result_summary={**stats, "urls": len(urls)})
        await session.commit()
    if created:
        enqueue_process(created)
    return dict(stats)
