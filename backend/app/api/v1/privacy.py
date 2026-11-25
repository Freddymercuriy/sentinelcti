"""Privacy governance: processing records (lawful basis per check) and retention policies."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Path
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.api.pagination import Cursor, Limit, Page, created_cursor, created_keyset, decode_cursor
from app.core import audit
from app.db import get_session
from app.models import ProcessingRecord, RetentionPolicy
from app.schemas.foundation import ProcessingRecordOut, RetentionOut, RetentionUpdate
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/privacy", tags=["privacy"])


@router.get("/processing-records", response_model=Page[ProcessingRecordOut])
async def list_processing_records(
    check_type: str | None = None,
    lawful_basis: str | None = None,
    outcome: str | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("privacy:read")),
) -> Page[ProcessingRecordOut]:
    stmt = (
        select(ProcessingRecord)
        .order_by(ProcessingRecord.started_at.desc(), ProcessingRecord.id.desc())
        .limit(limit + 1)
    )
    for column, value in (
        (ProcessingRecord.check_type, check_type),
        (ProcessingRecord.lawful_basis, lawful_basis),
        (ProcessingRecord.outcome, outcome),
    ):
        if value is not None:
            stmt = stmt.where(column == value)
    keyset = created_keyset(decode_cursor(cursor), ProcessingRecord.started_at, ProcessingRecord.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = list((await session.execute(stmt)).scalars())
    next_cursor = created_cursor(rows[limit - 1].started_at, rows[limit - 1].id) if len(rows) > limit else None
    return Page(items=[ProcessingRecordOut.model_validate(r) for r in rows[:limit]], next_cursor=next_cursor)


@router.get("/retention", response_model=list[RetentionOut])
async def list_retention(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("privacy:read")),
) -> list[RetentionOut]:
    rows = (await session.execute(select(RetentionPolicy).order_by(RetentionPolicy.data_class))).scalars()
    return [RetentionOut.model_validate(r) for r in rows]


@router.put("/retention/{data_class}", response_model=RetentionOut)
async def update_retention(
    body: RetentionUpdate,
    data_class: str = Path(max_length=50),
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("retention:write")),
) -> RetentionOut:
    policy = await session.get(RetentionPolicy, data_class)
    if policy is None:
        raise ApiError(404, "not_found", "Unknown data class")
    before = {"retention_days": policy.retention_days, "legal_hold": policy.legal_hold, "action": policy.action}
    policy.retention_days = body.retention_days
    if body.legal_hold is not None:
        policy.legal_hold = body.legal_hold
    if body.action is not None:
        policy.action = body.action
    policy.updated_by = principal.user_id
    await audit.record(
        session,
        action="retention.update",
        actor=principal,
        target_type="retention_policy",
        target_id=data_class,
        details={
            "before": before,
            "after": {
                "retention_days": policy.retention_days,
                "legal_hold": policy.legal_hold,
                "action": policy.action,
            },
        },
    )
    await session.commit()
    return RetentionOut.model_validate(policy)
