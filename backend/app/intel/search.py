"""Postgres search for ``/iocs`` (the source of truth; OpenSearch is a derived index).

Filters: ``q`` (ILIKE substring on the value, backed by the trigram index), ``type``, ``status``,
``min_confidence``, ``tag``, ``technique`` (GIN array containment), ``malware`` (case-insensitive family),
``seen_after``/``seen_before`` (on ``last_seen``) and ``source`` (EXISTS over ``ioc_sightings`` ->
``feed_sources.key``). Lists use keyset pagination on ``(last_seen DESC, id DESC)``.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass
from typing import Any

from sqlalchemy import Select, exists, func, select
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.pagination import created_cursor, created_keyset, decode_cursor, escape_like
from app.models import FeedSource, Ioc, IocSighting

NEW_IOC_HOURS = 24


@dataclass(frozen=True)
class IocFilters:
    q: str | None = None
    type: str | None = None
    source: str | None = None
    status: str | None = None
    min_confidence: int | None = None
    tag: str | None = None
    technique: str | None = None
    malware: str | None = None
    seen_after: dt.datetime | None = None
    seen_before: dt.datetime | None = None

    def as_dict(self) -> dict[str, Any]:
        """Non-empty filters, JSON-ready (used in the export audit entry)."""
        return {
            key: value.isoformat() if isinstance(value, dt.datetime) else value
            for key, value in asdict(self).items()
            if value is not None
        }


def sources_column() -> Any:
    """Correlated ``array_agg`` of the feed keys that reported an IOC (NULL when there is no sighting)."""
    return (
        select(func.array_agg(aggregate_order_by(FeedSource.key, FeedSource.key)))
        .select_from(IocSighting)
        .join(FeedSource, FeedSource.id == IocSighting.source_id)
        .where(IocSighting.ioc_id == Ioc.id)
        .correlate(Ioc)
        .scalar_subquery()
    )


def apply_filters(stmt: Select[Any], f: IocFilters) -> Select[Any]:
    if f.q:
        stmt = stmt.where(Ioc.value.ilike(f"%{escape_like(f.q)}%", escape="\\"))
    if f.type:
        stmt = stmt.where(Ioc.type == f.type)
    if f.status:
        stmt = stmt.where(Ioc.status == f.status)
    if f.min_confidence is not None:
        stmt = stmt.where(Ioc.confidence >= f.min_confidence)
    if f.tag:
        stmt = stmt.where(Ioc.tags.contains([f.tag]))
    if f.technique:
        stmt = stmt.where(Ioc.attack_techniques.contains([f.technique]))
    if f.malware:
        family = func.unnest(Ioc.malware_families).column_valued("family")
        stmt = stmt.where(select(family).where(func.lower(family) == f.malware.lower()).exists())
    if f.source:
        stmt = stmt.where(
            exists(
                select(IocSighting.ioc_id)
                .join(FeedSource, FeedSource.id == IocSighting.source_id)
                .where(IocSighting.ioc_id == Ioc.id, FeedSource.key == f.source)
            )
        )
    if f.seen_after:
        stmt = stmt.where(Ioc.last_seen >= f.seen_after)
    if f.seen_before:
        stmt = stmt.where(Ioc.last_seen < f.seen_before)
    return stmt


def ordered(stmt: Select[Any]) -> Select[Any]:
    return stmt.order_by(Ioc.last_seen.desc(), Ioc.id.desc())


def summary_query(f: IocFilters) -> Select[Any]:
    return ordered(apply_filters(select(Ioc, sources_column().label("sources")), f))


async def search_iocs(
    session: AsyncSession, f: IocFilters, *, limit: int, cursor: str | None
) -> tuple[list[tuple[Ioc, list[str]]], str | None]:
    stmt = summary_query(f).limit(limit + 1)
    keyset = created_keyset(decode_cursor(cursor), Ioc.last_seen, Ioc.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = [(ioc, list(sources or [])) for ioc, sources in await session.execute(stmt)]
    next_cursor = None
    if len(rows) > limit:
        last = rows[limit - 1][0]
        next_cursor = created_cursor(last.last_seen, last.id)
    return rows[:limit], next_cursor


async def count_iocs(session: AsyncSession, f: IocFilters) -> int:
    return int(await session.scalar(apply_filters(select(func.count()).select_from(Ioc), f)) or 0)


async def sources_for(session: AsyncSession, ioc: Ioc) -> list[str]:
    return list(await session.scalar(select(sources_column()).where(Ioc.id == ioc.id)) or [])


async def active_by_type(session: AsyncSession) -> dict[str, int]:
    """Active IOCs per type, types with none omitted: ``/iocs/stats`` ``by_type`` and the dashboard."""
    rows = await session.execute(
        select(Ioc.type, func.count()).where(Ioc.status == "active").group_by(Ioc.type).order_by(Ioc.type)
    )
    return {t: int(n) for t, n in rows.all()}


async def created_since(session: AsyncSession, since: dt.datetime) -> int:
    """IOCs new to the platform since ``since``, any status: ``/iocs/stats`` ``new_24h`` and the dashboard."""
    return int(await session.scalar(select(func.count()).select_from(Ioc).where(Ioc.created_at >= since)) or 0)


async def stats(session: AsyncSession, now: dt.datetime) -> dict[str, Any]:
    by_type = await active_by_type(session)
    by_source = await session.execute(
        select(FeedSource.key, func.count(func.distinct(IocSighting.ioc_id)))
        .join(IocSighting, IocSighting.source_id == FeedSource.id)
        .join(Ioc, Ioc.id == IocSighting.ioc_id)
        .where(Ioc.status == "active")
        .group_by(FeedSource.key)
        .order_by(FeedSource.key)
    )
    return {
        "active": sum(by_type.values()),
        "new_24h": await created_since(session, now - dt.timedelta(hours=NEW_IOC_HOURS)),
        "by_type": by_type,
        "by_source": {k: int(n) for k, n in by_source.all()},
    }


async def sightings_for(session: AsyncSession, ioc: Ioc) -> list[dict[str, Any]]:
    rows = await session.execute(
        select(IocSighting, FeedSource.key, FeedSource.name)
        .join(FeedSource, FeedSource.id == IocSighting.source_id)
        .where(IocSighting.ioc_id == ioc.id)
        .order_by(IocSighting.last_seen.desc(), FeedSource.key)
    )
    return [
        {
            "source": key,
            "source_name": name,
            "source_ref": s.source_ref,
            "first_seen": s.first_seen,
            "last_seen": s.last_seen,
            "times_seen": s.times_seen,
            "source_confidence": s.source_confidence,
            "context": s.context or {},
        }
        for s, key, name in rows.all()
    ]
