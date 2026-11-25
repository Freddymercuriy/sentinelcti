"""Module 1 IOC endpoints (docs/API.md "IOCs"). Postgres is the source of truth for every read."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import uuid
from collections.abc import AsyncIterator, Sequence
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.api.errors import ApiError
from app.api.pagination import Cursor, Limit, Page
from app.core import audit
from app.core.events import emit
from app.db import get_session, get_sessionmaker
from app.intel import search, stix
from app.intel.schemas import (
    MAX_IOC_TAGS,
    FeedKey,
    IocDetail,
    IocStats,
    IocStatus,
    IocSummary,
    IocType,
    StatusUpdate,
    TagsUpdate,
)
from app.intel.search import IocFilters
from app.intel.sink import load_allowlist
from app.models import Ioc, utcnow
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/iocs", tags=["iocs"])

EXPORT_MAX_ROWS = 50_000
EXPORT_CHUNK = 500
CSV_COLUMNS = (
    "id",
    "type",
    "value",
    "status",
    "confidence",
    "tlp",
    "first_seen",
    "last_seen",
    "expires_at",
    "sources",
    "source_count",
    "tags",
    "threat_types",
    "malware_families",
    "attack_techniques",
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _aware(value: dt.datetime | None) -> dt.datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value


def ioc_filters(
    q: str | None = Query(default=None, min_length=1, max_length=256),
    type: IocType | None = None,
    source: FeedKey | None = None,
    status: IocStatus | None = None,
    min_confidence: int | None = Query(default=None, ge=0, le=100),
    tag: str | None = Query(default=None, min_length=1, max_length=64),
    technique: str | None = Query(default=None, pattern=r"^T\d{4}(\.\d{3})?$"),
    malware: str | None = Query(default=None, min_length=1, max_length=100),
    seen_after: dt.datetime | None = None,
    seen_before: dt.datetime | None = None,
) -> IocFilters:
    return IocFilters(
        q=q,
        type=type,
        source=source,
        status=status,
        min_confidence=min_confidence,
        tag=tag.strip().lower() if tag else None,
        technique=technique,
        malware=malware,
        seen_after=_aware(seen_after),
        seen_before=_aware(seen_before),
    )


async def _get(session: AsyncSession, ioc_id: uuid.UUID, *, for_update: bool = False) -> Ioc:
    ioc = await session.get(Ioc, ioc_id, with_for_update=for_update)
    if ioc is None:
        raise ApiError(404, "not_found", "IOC not found")
    return ioc


async def _detail(session: AsyncSession, ioc: Ioc) -> IocDetail:
    sightings = await search.sightings_for(session, ioc)
    sources = sorted({s["source"] for s in sightings})
    return IocDetail(
        **IocSummary.summary_fields(ioc, sources),
        base_confidence=ioc.base_confidence,
        ttl_seconds=ioc.ttl_seconds,
        attributes=ioc.attributes or {},
        stix=ioc.stix or {},
        sightings=sightings,  # type: ignore[arg-type]
    )


@router.get("", response_model=Page[IocSummary])
async def list_iocs(
    filters: IocFilters = Depends(ioc_filters),
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("iocs:read")),
) -> Page[IocSummary]:
    rows, next_cursor = await search.search_iocs(session, filters, limit=limit, cursor=cursor)
    return Page(items=[IocSummary.build(ioc, sources) for ioc, sources in rows], next_cursor=next_cursor)


@router.get("/stats", response_model=IocStats)
async def ioc_stats(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("iocs:read")),
) -> IocStats:
    return IocStats(**await search.stats(session, utcnow()))


# --------------------------------------------------------------------------- export


def safe_cell(value: Any) -> str:
    """Neutralize spreadsheet formulas: prefix ``'`` when a cell starts with = + - @ tab or CR."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def _list_cell(values: Sequence[str]) -> str:
    return safe_cell(";".join(safe_cell(v) for v in values))


def csv_row(ioc: Ioc, sources: Sequence[str]) -> list[str]:
    return [
        safe_cell(ioc.id),
        safe_cell(ioc.type),
        safe_cell(ioc.value),
        safe_cell(ioc.status),
        safe_cell(ioc.confidence),
        safe_cell(ioc.tlp),
        safe_cell(ioc.first_seen.isoformat()),
        safe_cell(ioc.last_seen.isoformat()),
        safe_cell(ioc.expires_at.isoformat()),
        _list_cell(sources),
        safe_cell(ioc.source_count),
        _list_cell(ioc.tags),
        _list_cell(ioc.threat_types),
        _list_cell(ioc.malware_families),
        _list_cell(ioc.attack_techniques),
    ]


async def _iter_rows(filters: IocFilters, limit: int, *, with_stix: bool) -> AsyncIterator[list[Any]]:
    """Server-side cursor on a dedicated session (the request session is closed before streaming starts)."""
    stmt = search.summary_query(filters).limit(limit)
    if not with_stix:
        stmt = stmt.options(defer(Ioc.stix), defer(Ioc.attributes))
    async with get_sessionmaker()() as session:
        result = await session.stream(stmt.execution_options(yield_per=EXPORT_CHUNK))
        async for partition in result.partitions(EXPORT_CHUNK):
            yield list(partition)


async def _csv_stream(filters: IocFilters, limit: int) -> AsyncIterator[str]:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_COLUMNS)
    async for rows in _iter_rows(filters, limit, with_stix=False):
        for ioc, sources in rows:
            writer.writerow(csv_row(ioc, sources or []))
        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate()
    yield buffer.getvalue()


async def _stix_stream(filters: IocFilters, limit: int) -> AsyncIterator[str]:
    prelude = stix.prelude_objects()
    seen = {obj["id"] for obj in prelude}
    yield '{"type": "bundle", "id": "bundle--' + str(uuid.uuid4()) + '", "objects": ['
    yield ",".join(json.dumps(obj) for obj in prelude)
    async for rows in _iter_rows(filters, limit, with_stix=True):
        parts = []
        for ioc, _sources in rows:
            for obj in stix.stored_objects(ioc):
                if obj["id"] not in seen:
                    seen.add(obj["id"])
                    parts.append(json.dumps(obj))
        if parts:
            yield "," + ",".join(parts)
    yield "]}"


@router.get("/export")
async def export_iocs(
    format: Literal["stix", "csv"] = Query(...),
    filters: IocFilters = Depends(ioc_filters),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("iocs:export")),
) -> StreamingResponse:
    limit = EXPORT_MAX_ROWS
    total = await search.count_iocs(session, filters)
    rows, truncated = min(total, limit), total > limit
    await audit.record(
        session,
        action="ioc.export",
        actor=principal,
        target_type="ioc",
        details={"format": format, "filters": filters.as_dict(), "rows": rows, "truncated": truncated},
    )
    await session.commit()
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    headers = {
        "Content-Disposition": f'attachment; filename="sentinel-iocs-{stamp}.{"json" if format == "stix" else "csv"}"',
        "Cache-Control": "no-store",
        "X-Export-Rows": str(rows),
        "X-Export-Truncated": "true" if truncated else "false",
    }
    if format == "csv":
        return StreamingResponse(_csv_stream(filters, limit), media_type="text/csv; charset=utf-8", headers=headers)
    return StreamingResponse(
        _stix_stream(filters, limit), media_type="application/stix+json;version=2.1", headers=headers
    )


# --------------------------------------------------------------------------- single IOC


@router.get("/{ioc_id}", response_model=IocDetail)
async def get_ioc(
    ioc_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("iocs:read")),
) -> IocDetail:
    return await _detail(session, await _get(session, ioc_id))


@router.post("/{ioc_id}/tags", response_model=IocDetail)
async def update_tags(
    ioc_id: uuid.UUID,
    body: TagsUpdate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("iocs:write")),
) -> IocDetail:
    ioc = await _get(session, ioc_id, for_update=True)
    remove = set(body.remove)
    kept = [t for t in ioc.tags if t not in remove]
    removed = [t for t in ioc.tags if t in remove]
    added = [t for t in dict.fromkeys(body.add) if t not in kept]
    tags = kept + added
    if len(tags) > MAX_IOC_TAGS:
        raise ApiError(422, "too_many_tags", f"An IOC can carry at most {MAX_IOC_TAGS} tags")
    if tags != list(ioc.tags):
        ioc.tags = tags
        ioc.updated_at = utcnow()
        ioc.stix = stix.document_for(ioc)
        await emit(session, "ioc.updated", entity_type="ioc", entity_id=ioc.id, payload={"ioc_id": str(ioc.id)})
    await audit.record(
        session,
        action="ioc.tags",
        actor=principal,
        target_type="ioc",
        target_id=str(ioc.id),
        details={"added": added, "removed": removed},
    )
    await session.commit()
    return await _detail(session, ioc)


@router.patch("/{ioc_id}", response_model=IocDetail)
async def update_status(
    ioc_id: uuid.UUID,
    body: StatusUpdate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("iocs:write")),
) -> IocDetail:
    ioc = await _get(session, ioc_id, for_update=True)
    old = ioc.status
    if body.status == old:
        return await _detail(session, ioc)
    now = utcnow()
    if body.status == "false_positive":
        new = "false_positive"
    else:
        if old == "allowlisted" or (await load_allowlist(session, now)).match(ioc.type, ioc.value):
            raise ApiError(409, "allowlisted", "The IOC matches an allowlist entry; remove the entry instead")
        if old == "expired":
            raise ApiError(409, "expired", "The IOC has expired; it becomes active again when a feed reports it")
        new = "active" if ioc.expires_at > now else "expired"  # restoring a false positive
    ioc.status = new
    await emit(session, "ioc.updated", entity_type="ioc", entity_id=ioc.id, payload={"ioc_id": str(ioc.id)})
    await audit.record(
        session,
        action="ioc.status",
        actor=principal,
        target_type="ioc",
        target_id=str(ioc.id),
        details={"from": old, "to": new},
    )
    await session.commit()
    return await _detail(session, ioc)
