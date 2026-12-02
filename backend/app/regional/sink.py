"""The ``report`` sink (see ``app.feeds.base``): stores published reports as masked ``regional_items``.

Per observation, inside the runner's transaction:

1. normalize: HTML -> text with nh3 (no tags kept; script/style content dropped), entities unescaped, whitespace
   collapsed;
2. mask personal data and secrets with ``app.core.redact.redact_text`` (title, body, URL and external id). Masking
   runs on the whole normalized text *before* cutting, so a cut can never split a card number or e-mail address
   into a part the masker no longer recognizes;
3. cut: title <= 500 and snippet <= 1000 characters, on a word boundary. A report without a title gets the start
   of its body as title; a report with neither is ``rejected``;
4. canonicalize the URL (``app.intel.canonical.canonical_url``: lowercase host, no default port, user-info or
   fragment) and drop tracking parameters (``utm_*``, ``fbclid``, ``gclid`` ...); hash it (``url_sha256``) and the
   normalized masked content (``content_sha256``);
5. dedupe within the source on ``external_id``, then ``url_sha256``: a re-sighting only moves ``last_seen_at``
   (counted as ``updated``). An observation whose ``url_sha256`` or ``content_sha256`` matches a tombstone of the
   source (an item the region filter found irrelevant and deleted) is not stored again; the tombstone's ``seen_at``
   moves instead, so it lives as long as the source keeps listing the item (counted as ``updated``);
6. insert ``regional_items`` (status ``new``, the run's processing record, ``retention_until`` from the
   ``regional_items`` retention policy) and emit ``regional.item_created`` ``{item_id, source_key, status}``.

Structured claim sources (``ransomwarelive``) pass organization-level fields in ``ReportObservation.extra``; only
these keys are read: ``claimed_victim`` (masked like the text, at most 300 characters), ``country`` (one of the five),
``sector`` (mapped onto ``app.regional.sectors.SECTORS``), ``actor`` and ``is_claim``. Telegram posts pass
``has_media`` (bool) and ``media_sha256`` (hex sha256 of attachment metadata, at most 10; media are never stored).

Image URLs (stage 5, ``ReportObservation.media`` as ``ImageRef``): kept on a new item (``media_urls``, at most 4)
only while ``regional_settings.media.enabled`` is on, only for ``telegram_web``, ``rss`` and ``html`` sources and only
when ``app.regional.media.policy`` allows the URL (Telegram's CDN, or the source's own or ``allowed_hosts`` hosts;
https; unchanged by masking). The media worker fetches them once the pipeline has kept the item.

The raw text exists only in memory. The region filter, classification and clustering run afterwards, on the stored
masked text (``app.regional.pipeline``, task ``sentinel.regional.process``).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import re
import uuid
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, cast
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import nh3
from sqlalchemy import Table, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.core.events import emit
from app.core.redact import redact_text
from app.feeds.base import ReportObservation, SinkContext, SinkCounts, register_sink
from app.intel.canonical import InvalidIndicator, canonical_url
from app.models import RegionalItem, RegionalItemTombstone, RetentionPolicy
from app.models.regional import COUNTRIES, MAX_MEDIA, MAX_SNIPPET, MAX_TITLE, MAX_VICTIM
from app.regional.media import policy as media_policy
from app.regional.registry import get_settings_row
from app.regional.sectors import map_sector

CHUNK_SIZE = 500
MAX_EXTERNAL_ID = 512
DEFAULT_RETENTION_DAYS = 180
# Raw text beyond this point can never reach the 1000-char snippet; it is dropped before masking (keeps it fast).
MAX_BODY_INPUT = 4 * MAX_SNIPPET
MAX_TITLE_INPUT = 4 * MAX_TITLE
TRACKING_PARAMS = frozenset({"fbclid", "gclid", "dclid", "gbraid", "wbraid", "yclid", "msclkid", "mc_cid", "mc_eid"})
ITEM_TABLE = cast(Table, RegionalItem.__table__)

_BLOCK_TAG = re.compile(
    r"<(/?)(p|div|br|li|ul|ol|h[1-6]|tr|td|th|table|blockquote|section|article|header|footer|pre|hr)\b", re.I
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_LANGUAGE = re.compile(r"^[a-z]{2,3}(?:-[a-z0-9]{2,8})?$")


@dataclass(frozen=True)
class PreparedItem:
    external_id: str | None
    canonical_url: str | None
    url_sha256: str | None
    title: str
    snippet: str
    language: str | None
    published_at: dt.datetime | None
    content_sha256: str
    redaction_counts: dict[str, int]
    claimed_victim: str | None = None
    countries: tuple[str, ...] = ()
    sectors: tuple[str, ...] = ()
    actors: tuple[str, ...] = ()
    is_claim: bool | None = None
    has_media: bool = False
    media_sha256: tuple[str, ...] = ()
    media_urls: tuple[str, ...] = ()


# --------------------------------------------------------------------------- normalization


def html_to_text(value: str | None, *, limit: int | None = None) -> str:
    """Plain text from (possibly) HTML: tags removed, entities unescaped, whitespace collapsed."""
    if not value:
        return ""
    raw = value if limit is None else _cut_raw(value, limit)
    spaced = _BLOCK_TAG.sub(r" <\1\2", raw)
    cleaned = nh3.clean(spaced, tags=set())
    return " ".join(html.unescape(cleaned).split())


def _cut_raw(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    cut = value[:limit]
    space = max(cut.rfind(" "), cut.rfind("\n"), cut.rfind("\t"))
    return cut[:space] if space > 0 else cut


def cut_words(value: str, limit: int) -> str:
    """At most ``limit`` characters, ending on a word boundary when there is one."""
    if len(value) <= limit:
        return value
    cut = value[: limit + 1]
    space = cut.rfind(" ")
    return (cut[:space] if space > 0 else value[:limit]).rstrip()


def clean_url(url: str | None) -> str | None:
    """Canonical http(s) URL without tracking parameters, or ``None``."""
    if not url:
        return None
    try:
        canonical = canonical_url(url.strip())
    except InvalidIndicator:
        return None
    parts = urlsplit(canonical)
    if parts.scheme not in ("http", "https"):
        return None
    if parts.query:
        pairs = [
            (k, v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if not k.lower().startswith("utm_") and k.lower() not in TRACKING_PARAMS
        ]
        if len(pairs) != len(parse_qsl(parts.query, keep_blank_values=True)):
            canonical = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs, safe=":/@[]"), ""))
    return canonical


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def prepare(observation: ReportObservation, *, image_hosts: frozenset[str] = frozenset()) -> PreparedItem | None:
    """Normalize, mask, cut and hash one observation; ``None`` when nothing is left to store. Image URLs are kept
    only on ``image_hosts`` (empty: media analysis is off or the connector has no images)."""
    counts: Counter[str] = Counter()

    def masked(value: str) -> str:
        result = redact_text(value)
        counts.update(result.counts)
        return result.text

    body = masked(html_to_text(observation.text, limit=MAX_BODY_INPUT))
    title = masked(html_to_text(observation.title, limit=MAX_TITLE_INPUT))
    title = cut_words(title, MAX_TITLE) if title else cut_words(body, MAX_TITLE)
    if not title:
        return None
    snippet = cut_words(body, MAX_SNIPPET)

    url = clean_url(observation.url)
    url = masked(url) if url else None
    external_id = " ".join((observation.external_id or "").split())
    external_id = masked(external_id)[:MAX_EXTERNAL_ID] if external_id else ""
    language = (observation.language or "").strip().lower()
    published = observation.published_at
    if published is not None and published.tzinfo is None:
        published = published.replace(tzinfo=dt.UTC)
    extra = observation.extra or {}
    victim_raw = " ".join(str(extra.get("claimed_victim") or "").split())
    victim = cut_words(masked(victim_raw[: 4 * MAX_VICTIM]), MAX_VICTIM) if victim_raw else ""
    country = str(extra.get("country") or "").strip().upper()
    sector = map_sector(str(extra["sector"])) if extra.get("sector") else None
    actor = " ".join(str(extra.get("actor") or "").split())[:100]
    is_claim = extra.get("is_claim")
    media = tuple(
        dict.fromkeys(str(h) for h in extra.get("media_sha256") or () if isinstance(h, str) and _SHA256.match(h))
    )[:MAX_MEDIA]
    return PreparedItem(
        external_id=external_id or None,
        canonical_url=url,
        url_sha256=sha256_hex(url) if url else None,
        title=title,
        snippet=snippet,
        language=language if _LANGUAGE.match(language) else None,
        published_at=published,
        content_sha256=sha256_hex(f"{title}\n{snippet}".casefold()),
        redaction_counts=dict(counts),
        claimed_victim=victim or None,
        countries=(country,) if country in COUNTRIES else (),
        sectors=(sector,) if sector else (),
        actors=(actor,) if actor else (),
        is_claim=is_claim if isinstance(is_claim, bool) else None,
        has_media=extra.get("has_media") is True or bool(media),
        media_sha256=media,
        media_urls=tuple(media_policy.pick_urls(observation.media or (), image_hosts)),
    )


# --------------------------------------------------------------------------- persistence


async def _retention_days(ctx: SinkContext) -> int:
    days = await ctx.session.scalar(
        select(RetentionPolicy.retention_days).where(RetentionPolicy.data_class == "regional_items")
    )
    return int(days or DEFAULT_RETENTION_DAYS)


IdIndex = dict[str, uuid.UUID]


async def _existing(ctx: SinkContext, prepared: Sequence[PreparedItem]) -> tuple[IdIndex, IdIndex]:
    external_ids = {p.external_id for p in prepared if p.external_id}
    url_hashes = {p.url_sha256 for p in prepared if p.url_sha256}
    if not external_ids and not url_hashes:
        return {}, {}
    rows = await ctx.session.execute(
        select(RegionalItem.id, RegionalItem.external_id, RegionalItem.url_sha256).where(
            RegionalItem.source_id == ctx.source.id,
            or_(RegionalItem.external_id.in_(external_ids), RegionalItem.url_sha256.in_(url_hashes)),
        )
    )
    by_external: IdIndex = {}
    by_url: IdIndex = {}
    for item_id, external_id, url_hash in rows:
        if external_id:
            by_external[external_id] = item_id
        if url_hash:
            by_url[url_hash] = item_id
    return by_external, by_url


async def _tombstoned(ctx: SinkContext, prepared: Sequence[PreparedItem]) -> set[str]:
    """Hashes of ``prepared`` that match a tombstone of this source; those tombstones are refreshed."""
    url_hashes = {p.url_sha256 for p in prepared if p.url_sha256}
    contents = {p.content_sha256 for p in prepared}
    if not prepared:
        return set()
    rows = await ctx.session.execute(
        update(RegionalItemTombstone)
        .where(
            RegionalItemTombstone.source_id == ctx.source.id,
            or_(
                RegionalItemTombstone.url_sha256.in_(url_hashes),
                RegionalItemTombstone.content_sha256.in_(contents),
            ),
        )
        .values(seen_at=ctx.now)
        .returning(RegionalItemTombstone.url_sha256, RegionalItemTombstone.content_sha256)
    )
    hits: set[str] = set()
    for url_hash, content_hash in rows:
        if url_hash:
            hits.add(url_hash)
        hits.add(content_hash)
    return hits


async def _image_hosts(ctx: SinkContext) -> frozenset[str]:
    """Hosts whose image URLs may be kept for this source (empty while media analysis is off)."""
    if ctx.source.connector not in media_policy.MEDIA_CONNECTORS:
        return frozenset()
    if not media_policy.media_enabled(await get_settings_row(ctx.session)):
        return frozenset()
    return media_policy.allowed_image_hosts(ctx.source.connector, dict(ctx.source.config or {}))


async def _store_chunk(
    ctx: SinkContext, observations: Sequence[ReportObservation], retention: int, image_hosts: frozenset[str]
) -> SinkCounts:
    counts = SinkCounts()
    prepared: list[PreparedItem] = []
    for observation in observations:
        item = prepare(observation, image_hosts=image_hosts)
        if item is None:
            counts.rejected += 1
        else:
            prepared.append(item)

    by_external, by_url = await _existing(ctx, prepared)
    tombstoned = await _tombstoned(ctx, prepared)
    seen_ids: set[uuid.UUID] = set()
    new_rows: list[dict[str, Any]] = []
    batch_external: set[str] = set()
    batch_urls: set[str] = set()
    for item in prepared:
        known = (by_external.get(item.external_id) if item.external_id else None) or (
            by_url.get(item.url_sha256) if item.url_sha256 else None
        )
        if known is not None:
            seen_ids.add(known)
            counts.updated += 1
            continue
        if (item.url_sha256 and item.url_sha256 in tombstoned) or item.content_sha256 in tombstoned:
            counts.updated += 1
            continue
        if (item.external_id and item.external_id in batch_external) or (
            item.url_sha256 and item.url_sha256 in batch_urls
        ):
            counts.updated += 1  # repeated within this batch: a re-sighting of the row inserted below
            continue
        if item.external_id:
            batch_external.add(item.external_id)
        if item.url_sha256:
            batch_urls.add(item.url_sha256)
        new_rows.append(
            {
                "id": uuid.uuid4(),
                "source_id": ctx.source.id,
                "run_id": ctx.run.id,
                "external_id": item.external_id,
                "canonical_url": item.canonical_url,
                "url_sha256": item.url_sha256,
                "title": item.title,
                "snippet": item.snippet,
                "language": item.language,
                "published_at": item.published_at,
                "fetched_at": ctx.now,
                "last_seen_at": ctx.now,
                "content_sha256": item.content_sha256,
                "status": "new",
                "contains_personal_data": bool(item.redaction_counts),
                "redaction_counts": item.redaction_counts,
                "claimed_victim": item.claimed_victim,
                "countries": list(item.countries),
                "sectors": list(item.sectors),
                "actors": list(item.actors),
                "is_claim": item.is_claim,
                "has_media": item.has_media,
                "media_sha256": list(item.media_sha256),
                "media_urls": list(item.media_urls),
                "processing_record_id": ctx.run.processing_record_id,
                "retention_until": ctx.now + dt.timedelta(days=retention),
            }
        )

    if seen_ids:
        await ctx.session.execute(
            update(RegionalItem).where(RegionalItem.id.in_(seen_ids)).values(last_seen_at=ctx.now)
        )
    if new_rows:
        # ON CONFLICT DO NOTHING covers both partial unique indexes; runs of one source never overlap (source lock).
        result = await ctx.session.execute(
            pg_insert(ITEM_TABLE).values(new_rows).on_conflict_do_nothing().returning(ITEM_TABLE.c.id)
        )
        created = list(result.scalars())
        counts.created += len(created)
        counts.updated += len(new_rows) - len(created)
        for item_id in created:
            await emit(
                ctx.session,
                "regional.item_created",
                entity_type="regional_item",
                entity_id=item_id,
                payload={"item_id": str(item_id), "source_key": ctx.source.key, "status": "new"},
            )
    return counts


@register_sink("report")
async def store_reports(ctx: SinkContext, items: Sequence[Any]) -> SinkCounts:
    retention = await _retention_days(ctx)
    image_hosts = await _image_hosts(ctx)
    total = SinkCounts()
    observations = cast(Sequence[ReportObservation], items)
    for start in range(0, len(observations), CHUNK_SIZE):
        total += await _store_chunk(ctx, observations[start : start + CHUNK_SIZE], retention, image_hosts)
    return total
