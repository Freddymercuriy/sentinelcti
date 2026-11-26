"""Nightly IOC maintenance (the async body of ``sentinel.maintenance.ioc_decay``).

1. Decay, in id-ordered batches of ``DECAY_BATCH`` (one transaction each): recompute ``base_confidence`` and the
   decayed ``confidence`` from every sighting with its source's current reliability (the sink's formula, so a
   re-run of the sink and the job agree); IOCs without sightings decay their stored base. ``active`` IOCs whose
   ``expires_at`` has passed become ``expired``. Only changed rows are written; they get ``updated_at = now``, a
   regenerated STIX document when the confidence changed (STIX carries it), and an ``ioc.updated`` event.
   Inactive IOCs whose confidence already reached 0 are not scanned any more.
2. Allowlist lapse: ``allowlisted`` IOCs that no live entry matches any more (their entries expired) go back to
   ``active`` (or ``expired``), as ``DELETE /allowlist/{id}`` does for deleted entries.
3. One ``ioc.decay`` audit entry with the counts.

Every batch takes the indicator sink's advisory lock and locks its rows ``FOR UPDATE``, so feed batches,
allowlist changes and analyst edits never interleave with a decay write.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field, replace
from typing import Any

from sqlalchemy import bindparam, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core import audit
from app.core.events import emit
from app.intel import scoring, stix
from app.intel.allowlist import release_lapsed, serialize_with_ingest
from app.intel.sink import IOC_TABLE, SightingState, evidence_for, load_sightings
from app.models import utcnow

DECAY_BATCH = 1000
_C = IOC_TABLE.c
_COLUMNS = (
    _C.id,
    _C.type,
    _C.value,
    _C.status,
    _C.confidence,
    _C.base_confidence,
    _C.tlp,
    _C.first_seen,
    _C.last_seen,
    _C.expires_at,
    _C.tags,
    _C.threat_types,
    _C.malware_families,
    _C.attack_techniques,
    _C.created_at,
    _C.updated_at,
)


@dataclass
class DecayCounts:
    scanned: int = 0
    updated: int = 0
    expired: int = 0
    released: int = 0

    def as_dict(self) -> dict[str, int]:
        return asdict(self)


@dataclass(frozen=True)
class IocView:
    """The columns the decay needs; satisfies ``app.intel.stix.IndicatorLike``."""

    id: uuid.UUID
    type: str
    value: str
    status: str
    confidence: int
    base_confidence: int
    tlp: str
    first_seen: dt.datetime
    last_seen: dt.datetime
    expires_at: dt.datetime
    tags: list[str]
    threat_types: list[str]
    malware_families: list[str]
    attack_techniques: list[str]
    created_at: dt.datetime | None
    updated_at: dt.datetime | None
    stix: dict[str, Any] = field(default_factory=dict)


def decayed(view: IocView, sightings: Sequence[SightingState], now: dt.datetime) -> IocView:
    """The view with recomputed ``base_confidence``, ``confidence`` and ``status`` (pure)."""
    if sightings:
        score = scoring.confidence_for(evidence_for(sightings), ioc_type=view.type, last_seen=view.last_seen, now=now)
        base, confidence = score.base, score.confidence
    else:  # rows not written by the sink: decay the stored base
        base = view.base_confidence
        factor = scoring.decay(view.type, scoring.days_between(view.last_seen, now))
        confidence = scoring.clamp(scoring.round_half_up(base * factor))
    status = "expired" if view.status == "active" and view.expires_at <= now else view.status
    return replace(view, base_confidence=base, confidence=confidence, status=status)


_UPDATE = (
    update(IOC_TABLE)
    .where(_C.id == bindparam("b_id"))
    .values(
        confidence=bindparam("b_confidence"),
        base_confidence=bindparam("b_base"),
        status=bindparam("b_status"),
        updated_at=bindparam("b_updated_at"),
    )
)
_UPDATE_WITH_STIX = _UPDATE.values(stix=bindparam("b_stix"))


async def decay_batch(
    session: AsyncSession, *, after: uuid.UUID | None, now: dt.datetime, batch_size: int = DECAY_BATCH
) -> tuple[DecayCounts, uuid.UUID | None]:
    """Decay one batch after ``after`` (caller commits); returns the counts and the cursor (``None`` when done)."""
    await serialize_with_ingest(session)
    stmt = (
        select(*_COLUMNS)
        .where(or_(_C.status == "active", _C.confidence > 0))
        .order_by(_C.id)
        .limit(batch_size)
        .with_for_update()
    )
    if after is not None:
        stmt = stmt.where(_C.id > after)
    views = [IocView(**row._mapping) for row in await session.execute(stmt)]
    counts = DecayCounts(scanned=len(views))
    if not views:
        return counts, None
    sightings = await load_sightings(session, [v.id for v in views])
    plain: list[dict[str, Any]] = []
    with_stix: list[dict[str, Any]] = []
    for view in views:
        new = decayed(view, sightings.get(view.id, []), now)
        if (new.base_confidence, new.confidence, new.status) == (view.base_confidence, view.confidence, view.status):
            continue
        new = replace(new, updated_at=now)
        params = {
            "b_id": new.id,
            "b_confidence": new.confidence,
            "b_base": new.base_confidence,
            "b_status": new.status,
            "b_updated_at": now,
        }
        if new.confidence != view.confidence:
            with_stix.append({**params, "b_stix": stix.document_for(new)})
        else:
            plain.append(params)
        counts.updated += 1
        counts.expired += int(new.status == "expired" and view.status != "expired")
    for stmt_, rows in ((_UPDATE, plain), (_UPDATE_WITH_STIX, with_stix)):
        if rows:
            await session.execute(stmt_, rows)
    for params in [*plain, *with_stix]:
        ioc_id = params["b_id"]
        await emit(session, "ioc.updated", entity_type="ioc", entity_id=ioc_id, payload={"ioc_id": str(ioc_id)})
    return counts, views[-1].id if len(views) == batch_size else None


async def run_decay(
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    *,
    now: dt.datetime | None = None,
    batch_size: int = DECAY_BATCH,
) -> DecayCounts:
    if sessionmaker is None:
        from app.db import get_sessionmaker

        sessionmaker = get_sessionmaker()
    now = now or utcnow()
    total = DecayCounts()
    after: uuid.UUID | None = None
    while True:
        async with sessionmaker() as session:
            counts, after = await decay_batch(session, after=after, now=now, batch_size=batch_size)
            await session.commit()
        total.scanned += counts.scanned
        total.updated += counts.updated
        total.expired += counts.expired
        if after is None:
            break
    async with sessionmaker() as session:
        await serialize_with_ingest(session)
        total.released = await release_lapsed(session, now=now)
        await audit.record(
            session, action="ioc.decay", actor_type="system", actor_id="scheduler", details=total.as_dict()
        )
        await session.commit()
    return total
