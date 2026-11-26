"""Module 1 allowlist endpoints (docs/API.md "Allowlist")."""

from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.core import audit
from app.db import get_session
from app.intel.allowlist import canonical_entry_value
from app.intel.canonical import InvalidIndicator
from app.intel.schemas import AllowlistCreate, AllowlistOut
from app.intel.sink import SINK_LOCK_KEY
from app.models import AllowlistEntry, utcnow
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/allowlist", tags=["allowlist"])


def _aware(value: dt.datetime | None) -> dt.datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value


async def _serialize_with_ingest(session: AsyncSession) -> None:
    """Same advisory lock as the indicator sink: ingest batches never interleave with allowlist changes."""
    await session.execute(select(func.pg_advisory_xact_lock(SINK_LOCK_KEY)))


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
    await _serialize_with_ingest(session)
    if await session.scalar(
        select(AllowlistEntry.id).where(AllowlistEntry.type == body.type, AllowlistEntry.value == value)
    ):
        raise ApiError(409, "duplicate", "An allowlist entry with this type and value already exists")
    entry = AllowlistEntry(
        type=body.type, value=value, reason=body.reason, created_by=principal.user_id, expires_at=expires_at
    )
    session.add(entry)
    await session.flush()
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
            "allowlisted_iocs": 0,
        },
    )
    await session.commit()
    return AllowlistOut.build(entry)
