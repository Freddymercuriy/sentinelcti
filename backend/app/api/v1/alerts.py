"""Alerts (Module 7): triage list, stats, detail and lifecycle actions. See docs/API.md "Alerts"."""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting import lifecycle, stats
from app.alerting.queries import load_detail, summary_select, to_summary
from app.alerting.schemas import (
    TECHNIQUE_PATTERN,
    AlertDetail,
    AlertEventType,
    AlertPatch,
    AlertStats,
    AlertStatus,
    AlertSummary,
    AssignIn,
    Severity,
    TechniqueCount,
    TransitionIn,
)
from app.api.errors import ApiError
from app.api.pagination import Cursor, Limit, Page, created_cursor, created_keyset, decode_cursor, escape_like
from app.db import get_session
from app.models import Alert, utcnow
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _aware(value: dt.datetime) -> dt.datetime:
    return value if value.tzinfo else value.replace(tzinfo=dt.UTC)


async def _detail(session: AsyncSession, alert_id: uuid.UUID) -> AlertDetail:
    detail = await load_detail(session, alert_id)
    if detail is None:
        raise ApiError(404, "not_found", "Alert not found")
    return detail


async def _locked(session: AsyncSession, alert_id: uuid.UUID) -> Alert:
    alert = await session.get(Alert, alert_id, with_for_update=True, populate_existing=True)
    if alert is None:
        raise ApiError(404, "not_found", "Alert not found")
    return alert


@router.get("", response_model=Page[AlertSummary])
async def list_alerts(
    status: list[AlertStatus] | None = Query(default=None),
    severity: list[Severity] | None = Query(default=None),
    event_type: AlertEventType | None = None,
    technique: str | None = Query(default=None, pattern=TECHNIQUE_PATTERN),
    asset_id: uuid.UUID | None = None,
    q: str | None = Query(default=None, min_length=1, max_length=200),
    since: dt.datetime | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("alerts:read")),
) -> Page[AlertSummary]:
    stmt = summary_select().order_by(Alert.created_at.desc(), Alert.id.desc()).limit(limit + 1)
    if status:
        stmt = stmt.where(Alert.status.in_(status))
    if severity:
        stmt = stmt.where(Alert.severity.in_(severity))
    if event_type:
        stmt = stmt.where(Alert.event_type == event_type)
    if technique:
        stmt = stmt.where(Alert.attack_techniques.contains([technique]))
    if asset_id:
        stmt = stmt.where(Alert.asset_id == asset_id)
    if q:
        stmt = stmt.where(Alert.title.ilike(f"%{escape_like(q)}%", escape="\\"))
    if since:
        stmt = stmt.where(Alert.created_at >= _aware(since))
    keyset = created_keyset(decode_cursor(cursor), Alert.created_at, Alert.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = (await session.execute(stmt)).all()
    next_cursor = None
    if len(rows) > limit:
        last: Alert = rows[limit - 1][0]
        next_cursor = created_cursor(last.created_at, last.id)
    return Page(items=[to_summary(*row) for row in rows[:limit]], next_cursor=next_cursor)


@router.get("/stats", response_model=AlertStats)
async def alert_stats(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("alerts:read")),
) -> AlertStats:
    now = utcnow()
    return AlertStats(
        open_by_severity=await stats.open_by_severity(session),
        new_24h=await stats.created_since(session, now - dt.timedelta(hours=24)),
        by_status=await stats.by_status(session),
        top_techniques=[
            TechniqueCount(**t)
            for t in await stats.top_techniques(session, now - dt.timedelta(days=stats.TOP_TECHNIQUES_DAYS))
        ],
    )


@router.get("/{alert_id}", response_model=AlertDetail)
async def get_alert(
    alert_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("alerts:read")),
) -> AlertDetail:
    return await _detail(session, alert_id)


@router.post("/{alert_id}/transition", response_model=AlertDetail)
async def transition_alert(
    alert_id: uuid.UUID,
    body: TransitionIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("alerts:write")),
) -> AlertDetail:
    alert = await _locked(session, alert_id)
    await lifecycle.transition(session, alert, body.to, actor=principal, note=body.note)
    await session.commit()
    return await _detail(session, alert_id)


@router.post("/{alert_id}/assign", response_model=AlertDetail)
async def assign_alert(
    alert_id: uuid.UUID,
    body: AssignIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("alerts:write")),
) -> AlertDetail:
    alert = await _locked(session, alert_id)
    await lifecycle.assign(session, alert, body.assignee_id, actor=principal)
    await session.commit()
    return await _detail(session, alert_id)


@router.patch("/{alert_id}", response_model=AlertDetail)
async def update_alert(
    alert_id: uuid.UUID,
    body: AlertPatch,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("alerts:write")),
) -> AlertDetail:
    alert = await _locked(session, alert_id)
    await lifecycle.update(session, alert, tags=body.tags, attack_techniques=body.attack_techniques, actor=principal)
    await session.commit()
    return await _detail(session, alert_id)
