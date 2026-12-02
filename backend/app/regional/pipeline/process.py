"""``process_items``: the Module 8 pipeline over stored items (task ``sentinel.regional.process``).

Per item, in its own transaction, only while its status is ``new`` (``SELECT ... FOR UPDATE SKIP LOCKED``, so a
retry or a concurrent worker never processes it twice):

1. ``normalize``: language guess when the source gave none (``language``);
2. ``extract``: CVEs, defanged IOCs, mentions and the SimHash (``extract``, ``simhash``);
3. ``region``: deterministic score; irrelevant items are tombstoned and **deleted** (their text is not kept);
4. ``classify``: rules always; the local LLM refines when allowed (``app.regional.llm.service``); a borderline item
   becomes ``relevant`` or is deleted on the model's word, and stays ``needs_review`` without it;
5. defanged IOCs go to the ``indicator`` sink under the source's attribution with ``IOC_CONFIDENCE`` (30);
6. ``cluster`` into ``regional_incidents`` and refresh the incident aggregate;
7. ``asset_match``: ``regional.asset_match`` for each verified asset the report names;
8. CVEs: known ids raise the KEV floor; unknown ids are queued for an NVD lookup (``sentinel.feeds.nvd_lookup_cves``,
   once per id per day);
9. images (stage 5): a kept item that holds image URLs (only stored while media analysis is on) goes to
   ``sentinel.media.intake`` once its transaction has committed (``app.regional.media``).

Status flow: ``new`` -> ``relevant`` | ``needs_review`` | deleted (tombstone). Stats are counters only.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import emit
from app.core.redis import get_redis
from app.db import get_sessionmaker
from app.feeds.base import IndicatorObservation, SinkContext
from app.intel.sink import indicator_sink
from app.models import (
    FeedRun,
    FeedSource,
    RegionalItem,
    RegionalItemTombstone,
    RegionalSourceProfile,
    Vulnerability,
    utcnow,
)
from app.regional import dictionary
from app.regional.dictionary import Matcher
from app.regional.llm.base import ClassifyInput, LLMProvider
from app.regional.llm.service import LlmService, build_provider
from app.regional.pipeline import cluster
from app.regional.pipeline.assets import AssetTerm, load_asset_terms, match_assets
from app.regional.pipeline.classify import classify_rules, merge_llm
from app.regional.pipeline.extract import extract
from app.regional.pipeline.language import detect_language
from app.regional.pipeline.region import score_region
from app.regional.pipeline.simhash import simhash
from app.regional.registry import get_settings_row

logger = logging.getLogger(__name__)

IOC_CONFIDENCE = 30
NVD_QUEUE_TTL_SECONDS = 86400
_DEFAULT: Any = object()


@dataclass
class Context:
    matcher: Matcher
    thresholds: dict[str, Any]
    assets: list[AssetTerm]
    llm: LlmService
    incident_retention_days: int
    now: dt.datetime
    unknown_cves: list[str] = field(default_factory=list)
    media_items: list[uuid.UUID] = field(default_factory=list)
    stats: Counter[str] = field(default_factory=Counter)


def enqueue_nvd_lookup(cve_ids: list[str]) -> None:
    """Seam for tests (the test broker is unreachable)."""
    from app.workers.celery_app import celery_app

    celery_app.send_task("sentinel.feeds.nvd_lookup_cves", args=[cve_ids])


def enqueue_media_intake(item_ids: list[uuid.UUID]) -> None:
    """Queue ``sentinel.media.intake`` per item (seam for tests: the test broker is unreachable)."""
    from app.workers.celery_app import celery_app

    for item_id in item_ids:
        celery_app.send_task("sentinel.media.intake", args=[str(item_id)])


async def _queue_unknown_cves(cve_ids: Sequence[str], redis: Any) -> None:
    fresh = []
    for cve in dict.fromkeys(cve_ids):
        if await redis.set(f"regional:nvd:queued:{cve}", "1", nx=True, ex=NVD_QUEUE_TTL_SECONDS):
            fresh.append(cve)
    if fresh:
        enqueue_nvd_lookup(fresh)


async def process_items(
    item_ids: Sequence[uuid.UUID | str],
    *,
    provider: LLMProvider | None = _DEFAULT,
    now: dt.datetime | None = None,
    redis: Any = None,
    lock_wait: float | None = None,
) -> dict[str, int]:
    maker = get_sessionmaker()
    now = now or utcnow()
    redis = redis or get_redis()
    async with maker() as session:
        settings = await get_settings_row(session)
        llm_settings = dict(settings.llm or {})
        thresholds = dict(settings.thresholds or {})
        matcher = await dictionary.get_matcher(session)
        assets = await load_asset_terms(session)
        retention = await cluster.incident_retention_days(session)
        await session.commit()
    llm = LlmService(
        llm_settings,
        build_provider(llm_settings) if provider is _DEFAULT else provider,
        matcher,
        maker,
        redis=redis,
        lock_wait=lock_wait,
    )
    ctx = Context(matcher, thresholds, assets, llm, retention, now)
    try:
        for raw_id in item_ids:
            item_id = uuid.UUID(str(raw_id))
            media_mark = len(ctx.media_items)
            async with maker() as session:
                try:
                    outcome = await process_one(session, item_id, ctx)
                    await session.commit()
                except Exception:
                    await session.rollback()
                    del ctx.media_items[media_mark:]  # nothing of a rolled-back item is queued
                    logger.exception("regional item processing failed", extra={"item_id": str(item_id)})
                    outcome = "error"
            ctx.stats[outcome] += 1
    finally:
        await llm.aclose()
    if ctx.unknown_cves:
        await _queue_unknown_cves(ctx.unknown_cves, redis)
    if ctx.media_items:
        enqueue_media_intake(ctx.media_items)
        ctx.stats["media_intake"] += len(ctx.media_items)
    ctx.stats.update(llm.stats)
    return dict(ctx.stats)


async def _tombstone(session: AsyncSession, item: RegionalItem, now: dt.datetime) -> None:
    session.add(
        RegionalItemTombstone(
            source_id=item.source_id, url_sha256=item.url_sha256, content_sha256=item.content_sha256, seen_at=now
        )
    )
    await session.execute(delete(RegionalItem).where(RegionalItem.id == item.id))


async def _kev_flags(session: AsyncSession, cves: Sequence[str]) -> dict[str, bool]:
    if not cves:
        return {}
    rows = await session.execute(select(Vulnerability.cve_id, Vulnerability.kev).where(Vulnerability.cve_id.in_(cves)))
    return {cve: bool(kev) for cve, kev in rows}


async def _send_iocs(
    session: AsyncSession, source: FeedSource, item: RegionalItem, iocs: Sequence[dict[str, str]], now: dt.datetime
) -> None:
    run = await session.get(FeedRun, item.run_id) if item.run_id else None
    observations = [
        IndicatorObservation(
            type=ioc["type"],  # type: ignore[arg-type]
            value=ioc["value"],
            first_seen=item.published_at or item.fetched_at,
            last_seen=item.last_seen_at,
            confidence=IOC_CONFIDENCE,
            source_ref=f"regional_item:{item.id}",
            tags=("regional_report",),
        )
        for ioc in iocs
    ]
    # the indicator sink does not read the run; a transient row stands in when the run was purged
    await indicator_sink(SinkContext(session, source, run or FeedRun(source_id=source.id), now), observations)


async def process_one(session: AsyncSession, item_id: uuid.UUID, ctx: Context) -> str:
    item = await session.scalar(
        select(RegionalItem)
        .where(RegionalItem.id == item_id, RegionalItem.status == "new")
        .with_for_update(skip_locked=True)
    )
    if item is None:
        return "skipped"
    source = await session.get(FeedSource, item.source_id)
    if source is None:  # pragma: no cover - the FK cascades
        return "skipped"
    profile = await session.get(RegionalSourceProfile, item.source_id)
    source_type = profile.source_type if profile else "news"

    # 1-2 normalize, extract
    text = f"{item.title}\n{item.snippet}"
    if not item.language:
        item.language = detect_language(text)
    found = extract(text)
    item.cves, item.iocs, item.mentions = found.cves, found.iocs, found.mentions
    item.simhash = simhash(text)

    # 3 region
    region = score_region(
        ctx.matcher,
        # the claimed victim counts too: claim sources (ransomware.live, onion listings) keep it out of title/snippet
        texts=[
            item.title,
            item.snippet,
            *([item.claimed_victim] if item.claimed_victim else []),
            *(i["value"] for i in found.iocs),
            *found.mentions,
        ],
        url=item.canonical_url,
        source_type=source_type,
        country_focus=list(profile.country_focus or []) if profile else [],
        structured_countries=list(item.countries or []),
        thresholds=ctx.thresholds,
    )
    item.region_hits = region.hits()
    if region.decision == "irrelevant":
        await _tombstone(session, item, ctx.now)
        return "irrelevant"
    countries = list(dict.fromkeys([*(item.countries or []), *region.countries]))
    actors = list(dict.fromkeys([*(item.actors or []), *(m.value for m in region.matches if m.kind == "actor")]))

    # 5 classify: rules, then the LLM when allowed
    kev_flags = await _kev_flags(session, found.cves)
    kev = any(kev_flags.values())
    result = classify_rules(
        region.matches,
        structured_sectors=list(item.sectors or []),
        actors=actors,
        is_claim=item.is_claim is True,
        kev=kev,
    )
    status = "relevant" if region.decision == "relevant" else "needs_review"
    refinement = await ctx.llm.refine(
        session,
        ClassifyInput(
            title=item.title,
            text=item.snippet,
            source_type=source_type,
            language=item.language,
            countries=tuple(countries),
        ),
        connector=source.connector,
        now=ctx.now,
    )
    note = refinement.note
    if refinement.result is not None:
        validated = refinement.result
        if region.decision == "borderline":
            if not validated.relevant:
                await _tombstone(session, item, ctx.now)
                return "irrelevant_llm"
            status = "relevant"
        elif not validated.relevant:
            status, note = "needs_review", "llm_not_relevant"
        result = merge_llm(result, validated, model=refinement.model or "unknown", kev=kev)
        countries = list(dict.fromkeys([*countries, *validated.countries]))

    item.status = status
    if item.media_urls:
        ctx.media_items.append(item.id)
    item.countries = countries
    item.actors = actors
    item.category = result.category
    item.severity = result.severity
    item.sectors = result.sectors
    item.is_claim = result.is_claim
    item.confidence = result.confidence
    item.summary_uz = result.summary_uz
    item.classifier = result.classifier
    item.classify_note = note
    item.updated_at = ctx.now

    # 5b defanged IOCs -> indicator store (low confidence, source attribution)
    if found.iocs:
        await _send_iocs(session, source, item, found.iocs, ctx.now)

    # 6 cluster
    await session.flush()
    await cluster.lock_clusters(session)
    incident = await cluster.find_incident(session, item, ctx.now)
    created = incident is None
    if incident is None:
        incident = cluster.new_incident(item, ctx.now)
        session.add(incident)
        await session.flush()
    item.incident_id = incident.id
    await session.flush()
    await cluster.refresh_incident(session, incident, ctx.now, retention_days=ctx.incident_retention_days)
    ctx.stats["incident_created" if created else "incident_joined"] += 1

    # 7 asset match
    for asset, matched in match_assets(
        ctx.assets,
        texts=[item.title, item.snippet, item.claimed_victim or ""],
        hosts=[*found.mentions, *(i["value"] for i in found.iocs)],
    ):
        await emit(
            session,
            "regional.asset_match",
            entity_type="regional_incident",
            entity_id=incident.id,
            payload={
                "incident_id": incident.id,
                "item_id": item.id,
                "asset_id": asset.id,
                "matched": matched,
                "category": incident.category,
                "severity": incident.severity,
                "countries": list(incident.countries),
                "is_claim": incident.is_claim,
                "confidence": round(float(incident.confidence) * 100),
                "source_key": source.key,
            },
        )
        ctx.stats["asset_match"] += 1

    # 8 unknown CVEs -> NVD lookup (after commit, once per id per day)
    ctx.unknown_cves.extend(c for c in found.cves if c not in kev_flags)
    return status


async def pending_item_ids(session: AsyncSession, *, older_than: dt.datetime, limit: int) -> list[uuid.UUID]:
    rows = await session.execute(
        select(RegionalItem.id)
        .where(RegionalItem.status == "new", RegionalItem.fetched_at < older_than)
        .order_by(RegionalItem.fetched_at)
        .limit(limit)
    )
    return list(rows.scalars())


async def run_item_ids(session: AsyncSession, run_id: uuid.UUID) -> list[uuid.UUID]:
    rows = await session.execute(
        select(RegionalItem.id).where(RegionalItem.run_id == run_id, RegionalItem.status == "new")
    )
    return list(rows.scalars())
