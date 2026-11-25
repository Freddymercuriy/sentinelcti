"""Audit log browsing and hash-chain verification (admin only)."""

from __future__ import annotations

import dataclasses
import datetime as dt

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.api.pagination import Cursor, Limit, Page, decode_cursor, encode_cursor
from app.core import audit
from app.db import get_session
from app.models import AuditLog
from app.schemas.foundation import AuditEntryOut, VerifyOut
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=Page[AuditEntryOut])
async def list_audit(
    action: str | None = Query(default=None, max_length=100),
    actor_id: str | None = Query(default=None, max_length=100),
    target_type: str | None = Query(default=None, max_length=50),
    target_id: str | None = Query(default=None, max_length=200),
    outcome: str | None = Query(default=None, pattern="^(success|denied|error)$"),
    since: dt.datetime | None = None,
    until: dt.datetime | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("audit:read")),
) -> Page[AuditEntryOut]:
    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit + 1)
    for column, value in (
        (AuditLog.action, action),
        (AuditLog.actor_id, actor_id),
        (AuditLog.target_type, target_type),
        (AuditLog.target_id, target_id),
        (AuditLog.outcome, outcome),
    ):
        if value is not None:
            stmt = stmt.where(column == value)
    if since:
        stmt = stmt.where(AuditLog.ts >= since)
    if until:
        stmt = stmt.where(AuditLog.ts < until)
    c = decode_cursor(cursor)
    if c is not None:
        try:
            stmt = stmt.where(AuditLog.id < int(c["id"]))
        except (KeyError, ValueError, TypeError):
            raise ApiError(422, "invalid_cursor", "Invalid pagination cursor") from None
    rows = list((await session.execute(stmt)).scalars())
    next_cursor = encode_cursor({"id": rows[limit - 1].id}) if len(rows) > limit else None
    return Page(items=[AuditEntryOut.model_validate(r) for r in rows[:limit]], next_cursor=next_cursor)


@router.get("/verify", response_model=VerifyOut)
async def verify(
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("audit:verify")),
) -> VerifyOut:
    result = await audit.verify_chain(session)
    await audit.record(
        session,
        action="audit.verify",
        actor=principal,
        outcome="success" if result.ok else "error",
        details={"ok": result.ok, "checked": result.checked, "first_broken_id": result.first_broken_id},
    )
    await session.commit()
    return VerifyOut(**dataclasses.asdict(result))
