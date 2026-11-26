"""Allowlist entries: canonical values, applied at ingest (``app.intel.sink``) and retroactively (``/allowlist``).

Entry values use the IOC canonical forms (``app.intel.canonical.canonical_allowlist_value``). CIDR entries
broader than ``/8`` (IPv4) or ``/16`` (IPv6) are refused: they would silently drop a large part of all IP
intelligence.

Retroactive matching uses the same ``AllowlistMatcher`` as the sink, so ingest-time and retroactive semantics
cannot drift: SQL selects a superset of candidates (indexed exact lookup, ``inet <<= cidr``, trigram ``LIKE``)
and the matcher confirms each one. Status changes are compare-and-set on the expected current status and emit
``ioc.updated`` (re-index) in the caller's transaction. Callers serialize with the sink through
``serialize_with_ingest`` so a concurrent feed batch cannot resurrect a just-allowlisted value.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import ColumnElement, and_, case, cast, func, literal, null, select, update
from sqlalchemy.dialects.postgresql import CIDR, INET
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.pagination import escape_like
from app.core.events import emit
from app.intel.canonical import InvalidIndicator, canonical_allowlist_value
from app.intel.matching import AllowlistMatcher
from app.intel.sink import IOC_TABLE, SINK_LOCK_KEY, load_allowlist
from app.models.intel import value_hash

MIN_CIDR_PREFIX = {4: 8, 6: 16}
UPDATE_CHUNK = 1000
IP_TYPES = ("ipv4", "ipv6")
LOCK_NOT_AVAILABLE = "55P03"  # SQLSTATE raised when lock_timeout expires
_C = IOC_TABLE.c


def canonical_entry_value(entry_type: str, value: str) -> str:
    canonical = canonical_allowlist_value(entry_type, value)
    if entry_type == "cidr":
        network = ipaddress.ip_network(canonical)
        minimum = MIN_CIDR_PREFIX[network.version]
        if network.prefixlen < minimum:
            raise InvalidIndicator(f"CIDR range is too broad (at most /{minimum} for IPv{network.version})")
    return canonical


class IngestBusy(Exception):
    """The indicator sink's lock was not granted within the timeout (a feed import is writing)."""


async def serialize_with_ingest(session: AsyncSession, *, timeout_ms: int | None = None) -> None:
    """Take the indicator sink's transaction-scoped advisory lock; with ``timeout_ms`` the wait is bounded (the
    ``lock_timeout`` then applies to the rest of the transaction) and ``IngestBusy`` is raised on expiry."""
    if timeout_ms is not None:
        await session.execute(select(func.set_config("lock_timeout", f"{int(timeout_ms)}ms", True)))
    try:
        await session.execute(select(func.pg_advisory_xact_lock(SINK_LOCK_KEY)))
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) == LOCK_NOT_AVAILABLE:
            raise IngestBusy from exc
        raise


def candidate_filter(entry_type: str, value: str) -> ColumnElement[bool]:
    """SQL superset of the IOCs an entry can match (confirmed afterwards by ``AllowlistMatcher``)."""
    if entry_type == "cidr":
        address = case((_C.type.in_(IP_TYPES), cast(_C.value, INET)), else_=null())  # never casts a domain
        return and_(_C.type.in_(IP_TYPES), address.op("<<=")(cast(literal(value), CIDR)))
    if entry_type == "domain_suffix":
        return and_(_C.type.in_(("domain", "url")), _C.value.like(f"%{escape_like(value)}%", escape="\\"))
    if entry_type == "url_prefix":
        return and_(_C.type == "url", _C.value.like(f"{escape_like(value)}%", escape="\\"))
    return and_(_C.type == entry_type, _C.value_sha256 == value_hash(value))


async def matching_iocs(session: AsyncSession, entry_type: str, value: str, *, statuses: Sequence[str]) -> list[Any]:
    """Rows ``(id, type, value, expires_at)`` in the given statuses that the entry matches."""
    rows = await session.execute(
        select(_C.id, _C.type, _C.value, _C.expires_at)
        .where(_C.status.in_(statuses), candidate_filter(entry_type, value))
        .order_by(_C.id)
    )
    matcher = AllowlistMatcher([(None, entry_type, value)])
    return [row for row in rows if matcher.match(row.type, row.value)]


async def _transition(
    session: AsyncSession, ids: Sequence[uuid.UUID], *, expected: str, status: Any, now: dt.datetime
) -> list[uuid.UUID]:
    changed: list[uuid.UUID] = []
    for start in range(0, len(ids), UPDATE_CHUNK):
        result = await session.execute(
            update(IOC_TABLE)
            .where(_C.id.in_(ids[start : start + UPDATE_CHUNK]), _C.status == expected)
            .values(status=status, updated_at=now)
            .returning(_C.id)
        )
        changed.extend(result.scalars())
    for ioc_id in changed:
        await emit(session, "ioc.updated", entity_type="ioc", entity_id=ioc_id, payload={"ioc_id": str(ioc_id)})
    return changed


async def apply_entry(session: AsyncSession, entry_type: str, value: str, *, now: dt.datetime) -> int:
    """Retroactively allowlist the *active* IOCs an entry matches; returns how many changed."""
    rows = await matching_iocs(session, entry_type, value, statuses=("active",))
    return len(await _transition(session, [r.id for r in rows], expected="active", status="allowlisted", now=now))


def _restored_status(now: dt.datetime) -> Any:
    """An IOC leaving the allowlist is active again, or expired when its TTL ran out meanwhile."""
    return case((_C.expires_at > now, "active"), else_="expired")


async def _restore_unmatched(session: AsyncSession, rows: Sequence[Any], *, now: dt.datetime) -> int:
    if not rows:
        return 0
    live = await load_allowlist(session, now)  # non-expired entries only
    restore = [r.id for r in rows if not live.match(r.type, r.value)]
    return len(await _transition(session, restore, expected="allowlisted", status=_restored_status(now), now=now))


async def release_entry(session: AsyncSession, entry_type: str, value: str, *, now: dt.datetime) -> int:
    """Re-evaluate the allowlisted IOCs a just-deleted (flushed) entry matched; returns how many were restored."""
    rows = await matching_iocs(session, entry_type, value, statuses=("allowlisted",))
    return await _restore_unmatched(session, rows, now=now)


async def release_lapsed(session: AsyncSession, *, now: dt.datetime) -> int:
    """Nightly: restore allowlisted IOCs that no live entry matches any more (their entries expired)."""
    rows = (
        await session.execute(
            select(_C.id, _C.type, _C.value, _C.expires_at).where(_C.status == "allowlisted").order_by(_C.id)
        )
    ).all()
    return await _restore_unmatched(session, rows, now=now)
