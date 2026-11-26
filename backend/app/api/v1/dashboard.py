"""Dashboard (Module 7): KPI summary and daily timeseries. See docs/API.md "Dashboard and realtime stream".

Aggregate definitions live in ``app.alerting.dashboard``; the realtime feed is ``GET /stream`` (stream.py).
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting import dashboard
from app.alerting.schemas import DashboardSummary, Timeseries, TimeseriesMetric
from app.db import get_session
from app.models import utcnow
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummary)
async def dashboard_summary(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("dashboard:read")),
) -> DashboardSummary:
    return await dashboard.summary(session, now=utcnow())


@router.get("/timeseries", response_model=Timeseries)
async def dashboard_timeseries(
    metric: TimeseriesMetric,
    days: Annotated[int, Query(ge=1, le=dashboard.TIMESERIES_MAX_DAYS)] = dashboard.TIMESERIES_DEFAULT_DAYS,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("dashboard:read")),
) -> Timeseries:
    return await dashboard.timeseries(session, metric, days=days, now=utcnow())
