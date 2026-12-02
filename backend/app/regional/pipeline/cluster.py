"""Dedupe and clustering of items into ``regional_incidents``, and the incident aggregate.

An item joins the most recently seen incident that matches, tried in this order:

1. the same canonical URL (``url_sha256``) as an item of the incident (any source, any age);
2. the same normalized ``claimed_victim`` (``victim_key``) within ``VICTIM_WINDOW`` (14 days);
3. a shared CVE id or a shared defanged IOC within ``SHARED_INDICATOR_WINDOW`` (30 days; a bounded window keeps
   two unrelated stories that exploit the same well-known CVE from merging forever; the brief sets no window);
4. a SimHash within ``SIMHASH_MAX_DISTANCE`` (3) bits of an item fetched in the last ``SIMHASH_WINDOW`` (7 days).

Otherwise a new incident starts. Clustering runs under one transaction-scoped advisory lock, so concurrent workers
never create twin incidents.

**Confidence** is the existing ``noisy_or`` (``app.intel.scoring``) over *independent* sources: sources sharing a
``source_family`` count once, with the best reliability of the family. Reliability -> probability is the Admiralty
map ``ADMIRALTY`` (A 0.9, B 0.75, C 0.6, D 0.4, E 0.2, F 0.3: F "cannot be judged" sits above E "unreliable").
Every family contributes with full item credibility (100); the claim state is shown separately (``is_claim``).
``source_count`` counts distinct sources, ``independent_source_count`` distinct families.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from collections import Counter
from collections.abc import Sequence
from decimal import Decimal
from typing import Any

from sqlalchemy import BigInteger, and_, cast, func, literal, or_, select
from sqlalchemy.dialects.postgresql import BIT
from sqlalchemy.ext.asyncio import AsyncSession

from app.intel.scoring import noisy_or
from app.models import FeedSource, RegionalIncident, RegionalItem, RegionalSourceProfile, RetentionPolicy
from app.models.regional import MAX_TITLE
from app.regional.dictionary import normalize
from app.regional.pipeline.classify import max_severity
from app.regional.pipeline.summary import template_summary

ADMIRALTY = {"A": 0.9, "B": 0.75, "C": 0.6, "D": 0.4, "E": 0.2, "F": 0.3}
SIMHASH_WINDOW = dt.timedelta(days=7)
SIMHASH_MAX_DISTANCE = 3
VICTIM_WINDOW = dt.timedelta(days=14)
SHARED_INDICATOR_WINDOW = dt.timedelta(days=30)
CLUSTER_LOCK_KEY = 0x52454749_4F4E414C  # "REGIONAL"
MAX_MENTIONS = 50
MAX_IOCS = 100
DEFAULT_INCIDENT_RETENTION_DAYS = 365
KEV_FAMILY = "cisa_kev"
KEV_EVIDENCE: dict[str, Any] = {"family": KEV_FAMILY, "source_key": KEV_FAMILY, "reliability": "A", "p": ADMIRALTY["A"]}
_LEGAL_FORMS = re.compile(
    r"\b(?:llc|ltd|inc|corp|co|plc|jsc|ojsc|cjsc|ao|oao|zao|pao|ooo|too|tov|mchj|aj|qk|xk|ip|gmbh|sa|ag)\b"
)  # Cyrillic OOO/AO/TOO fold to these Latin forms through the dictionary's look-alike folding


def victim_key(victim: str | None) -> str | None:
    if not victim:
        return None
    name = " ".join(_LEGAL_FORMS.sub(" ", normalize(victim)).split())
    return hashlib.sha256(name.encode()).hexdigest() if name else None


async def lock_clusters(session: AsyncSession) -> None:
    await session.execute(select(func.pg_advisory_xact_lock(CLUSTER_LOCK_KEY)))


async def find_incident(session: AsyncSession, item: RegionalItem, now: dt.datetime) -> RegionalIncident | None:
    candidate: Any = None
    if item.url_sha256:
        candidate = await session.scalar(
            select(RegionalItem.incident_id)
            .where(
                RegionalItem.url_sha256 == item.url_sha256,
                RegionalItem.id != item.id,
                RegionalItem.incident_id.is_not(None),
            )
            .order_by(RegionalItem.last_seen_at.desc())
            .limit(1)
        )
    key = victim_key(item.claimed_victim)
    if candidate is None and key:
        candidate = await session.scalar(
            select(RegionalIncident.id)
            .where(RegionalIncident.victim_key == key, RegionalIncident.last_seen_at >= now - VICTIM_WINDOW)
            .order_by(RegionalIncident.last_seen_at.desc())
            .limit(1)
        )
    if candidate is None and (item.cves or item.iocs):
        shared = []
        if item.cves:
            shared.append(RegionalIncident.cves.overlap(list(item.cves)))
        for ioc in item.iocs or []:
            shared.append(RegionalIncident.iocs.contains([ioc]))
        candidate = await session.scalar(
            select(RegionalIncident.id)
            .where(or_(*shared), RegionalIncident.last_seen_at >= now - SHARED_INDICATOR_WINDOW)
            .order_by(RegionalIncident.last_seen_at.desc())
            .limit(1)
        )
    if candidate is None and item.simhash is not None:
        xor = RegionalItem.simhash.op("#")(literal(item.simhash, BigInteger))
        distance = func.bit_count(cast(xor, BIT(64)))
        candidate = await session.scalar(
            select(RegionalItem.incident_id)
            .where(
                and_(
                    RegionalItem.simhash.is_not(None),
                    RegionalItem.incident_id.is_not(None),
                    RegionalItem.id != item.id,
                    RegionalItem.fetched_at >= now - SIMHASH_WINDOW,
                    distance <= SIMHASH_MAX_DISTANCE,
                )
            )
            .order_by(distance, RegionalItem.fetched_at.desc())
            .limit(1)
        )
    if candidate is None:
        return None
    return await session.get(RegionalIncident, candidate, with_for_update=True)


async def incident_retention_days(session: AsyncSession) -> int:
    days = await session.scalar(
        select(RetentionPolicy.retention_days).where(RetentionPolicy.data_class == "regional_incidents")
    )
    return int(days or DEFAULT_INCIDENT_RETENTION_DAYS)


def new_incident(item: RegionalItem, now: dt.datetime) -> RegionalIncident:
    return RegionalIncident(
        title=(item.title or "Untitled report")[:MAX_TITLE],
        first_seen_at=item.published_at or item.fetched_at or now,
        last_seen_at=now,
    )


def _union(values: Sequence[Sequence[Any]], limit: int | None = None) -> list[Any]:
    out: list[Any] = []
    for group in values:
        for value in group or ():
            if value not in out:
                out.append(value)
    return out[:limit] if limit else out


def _category(items: Sequence[RegionalItem]) -> str:
    counts = Counter(i.category for i in items if i.category and i.category != "other")
    return counts.most_common(1)[0][0] if counts else "other"


async def refresh_incident(
    session: AsyncSession, incident: RegionalIncident, now: dt.datetime, *, retention_days: int
) -> None:
    """Recompute the aggregate of ``incident`` from its items (and its KEV origin for global-critical ones)."""
    rows = (
        await session.execute(
            select(RegionalItem, FeedSource.key, FeedSource.reliability, RegionalSourceProfile.source_family)
            .join(FeedSource, FeedSource.id == RegionalItem.source_id)
            .outerjoin(RegionalSourceProfile, RegionalSourceProfile.source_id == RegionalItem.source_id)
            .where(RegionalItem.incident_id == incident.id)
            .order_by(RegionalItem.fetched_at, RegionalItem.id)
        )
    ).all()
    items = [row[0] for row in rows]
    best: dict[str, dict[str, Any]] = {}
    sources: set[str] = set()
    for _item, key, reliability, family in rows:
        sources.add(key)
        family = family or key
        p = ADMIRALTY.get(reliability or "F", ADMIRALTY["F"])
        if family not in best or p > best[family]["p"]:
            best[family] = {"family": family, "source_key": key, "reliability": reliability, "p": p}
    if incident.global_critical:
        best.setdefault(KEV_FAMILY, dict(KEV_EVIDENCE))
        sources.add(KEV_FAMILY)
    breakdown = sorted(best.values(), key=lambda e: (-e["p"], e["family"]))
    incident.confidence_breakdown = breakdown
    incident.confidence = Decimal(str(round(noisy_or((e["p"], 100) for e in breakdown), 3)))
    incident.source_count = len(sources)
    incident.independent_source_count = len(breakdown)
    if items:
        incident.countries = _union([i.countries for i in items])
        incident.sectors = _union([incident.sectors, *(i.sectors for i in items)])
        incident.actors = _union([incident.actors, *(i.actors for i in items)])
        incident.cves = _union([incident.cves, *(i.cves for i in items)])
        incident.iocs = _union([incident.iocs, *(i.iocs for i in items)], MAX_IOCS)
        incident.mentions = _union([incident.mentions, *(i.mentions for i in items)], MAX_MENTIONS)
        incident.is_claim = all(i.is_claim is True for i in items) and not incident.global_critical
        severities = [i.severity for i in items if i.severity]
        incident.severity = "critical" if incident.global_critical else max_severity(severities)
        if not incident.global_critical:
            incident.category = _category(items)
        victim = next((i.claimed_victim for i in items if i.claimed_victim), None)
        if victim and not incident.claimed_victim:
            incident.claimed_victim = victim
            incident.victim_key = victim_key(victim)
        incident.first_seen_at = min(
            [incident.first_seen_at, *(i.published_at or i.fetched_at for i in items)], key=_utc
        )
        incident.last_seen_at = max([incident.last_seen_at, *(i.last_seen_at for i in items)], key=_utc)
        llm_summary = next(
            (i.summary_uz for i in reversed(items) if i.summary_uz and (i.classifier or "").startswith("llm:")),
            None,
        )
    else:
        llm_summary = None
    if incident.summary_source != "analyst":
        if llm_summary:
            incident.summary_uz, incident.summary_source = llm_summary, "llm"
        else:
            incident.summary_uz = template_summary(
                category=incident.category,
                severity=incident.severity,
                countries=incident.countries,
                cves=incident.cves,
                is_claim=incident.is_claim,
                sources=incident.source_count,
                global_critical=incident.global_critical,
            )
            incident.summary_source = "template"
    incident.retention_until = _utc(incident.last_seen_at) + dt.timedelta(days=retention_days)
    incident.updated_at = now


def _utc(value: dt.datetime) -> dt.datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=dt.UTC)
