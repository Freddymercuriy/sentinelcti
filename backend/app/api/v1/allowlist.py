"""Module 1 allowlist endpoints (docs/API.md "Allowlist")."""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.core import audit
from app.db import get_session
from app.intel.allowlist import (
    IngestBusy,
    apply_entry,
    canonical_entry_value,
    release_entry,
    serialize_with_ingest,
)
from app.intel.canonical import InvalidIndicator
from app.intel.schemas import AllowlistCreate, AllowlistOut
from app.models import AllowlistEntry, utcnow
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/allowlist", tags=["allowlist"])

LOCK_TIMEOUT_MS = 10_000  # longest wait for a running feed batch before answering 503
RETRY_AFTER_SECONDS = 10


async def _lock_ingest(session: AsyncSession) -> None:
    """Serialize with the indicator sink so a feed batch cannot re-add a value being allowlisted (bounded wait)."""
    try:
        await serialize_with_ingest(session, timeout_ms=LOCK_TIMEOUT_MS)
    except IngestBusy:
        raise ApiError(
            503,
            "busy",
            "A feed import is writing indicators; retry shortly",
            headers={"Retry-After": str(RETRY_AFTER_SECONDS)},
        ) from None


def _aware(value: dt.datetime | None) -> dt.datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value


@router.get("", response_model=list[AllowlistOut])
async def list_entries(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("iocs:read")),
) -> list[AllowlistOut]:
    rows = await session.scalars(
        select(AllowlistEntry).order_by(AllowlistEntry.created_at.desc(), AllowlistEntry.id.desc())
    )
    return [AllowlistOut.build(entry) for entry in rows]


@router.post("", status_code=201, response_model=AllowlistOut)
async def create_entry(
    body: AllowlistCreate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("allowlist:write")),
) -> AllowlistOut:
    try:
        value = canonical_entry_value(body.type, body.value)
    except InvalidIndicator as exc:
        raise ApiError(422, "invalid_value", str(exc)) from None
    now = utcnow()
    expires_at = _aware(body.expires_at)
    if expires_at is not None and expires_at <= now:
        raise ApiError(422, "invalid_value", "expires_at must be in the future")
    await _lock_ingest(session)
    if await session.scalar(
        select(AllowlistEntry.id).where(AllowlistEntry.type == body.type, AllowlistEntry.value == value)
    ):
        raise ApiError(409, "duplicate", "An allowlist entry with this type and value already exists")
    entry = AllowlistEntry(
        type=body.type, value=value, reason=body.reason, created_by=principal.user_id, expires_at=expires_at
    )
    session.add(entry)
    await session.flush()
    allowlisted = await apply_entry(session, entry.type, entry.value, now=now)
    await audit.record(
        session,
        action="allowlist.create",
        actor=principal,
        target_type="allowlist_entry",
        target_id=str(entry.id),
        details={
            "type": entry.type,
            "value": entry.value,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "allowlisted_iocs": allowlisted,
        },
    )
    await session.commit()
    return AllowlistOut.build(entry)


@router.delete("/{entry_id}", status_code=204, response_class=Response)
async def delete_entry(
    entry_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("allowlist:write")),
) -> Response:
    await _lock_ingest(session)
    entry = await session.get(AllowlistEntry, entry_id, with_for_update=True)
    if entry is None:
        raise ApiError(404, "not_found", "Allowlist entry not found")
    entry_type, value = entry.type, entry.value
    await session.delete(entry)
    await session.flush()
    restored = await release_entry(session, entry_type, value, now=utcnow())
    await audit.record(
        session,
        action="allowlist.delete",
        actor=principal,
        target_type="allowlist_entry",
        target_id=str(entry_id),
        details={"type": entry_type, "value": value, "restored_iocs": restored},
    )
    await session.commit()
    return Response(status_code=204)
