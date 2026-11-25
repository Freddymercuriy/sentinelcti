"""Alert aggregates shared by ``GET /alerts/stats`` and ``GET /dashboard/summary``."""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import func, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Alert, AttackTechnique
from app.models.alerting import ALERT_STATUSES, OPEN_ALERT_STATUSES, SEVERITIES

TOP_TECHNIQUES_DAYS = 30
TOP_TECHNIQUES_LIMIT = 10


def _zero_filled(keys: tuple[str, ...], rows: Any) -> dict[str, int]:
    out = dict.fromkeys(keys, 0)
    for key, count in rows:
        out[key] = int(count)
    return out


async def open_by_severity(session: AsyncSession) -> dict[str, int]:
    rows = await session.execute(
        select(Alert.severity, func.count()).where(Alert.status.in_(OPEN_ALERT_STATUSES)).group_by(Alert.severity)
    )
    return _zero_filled(SEVERITIES, rows.all())


async def created_since(session: AsyncSession, since: dt.datetime) -> int:
    return int(await session.scalar(select(func.count()).select_from(Alert).where(Alert.created_at >= since)) or 0)


async def by_status(session: AsyncSession) -> dict[str, int]:
    rows = await session.execute(select(Alert.status, func.count()).group_by(Alert.status))
    return _zero_filled(ALERT_STATUSES, rows.all())


async def top_techniques(
    session: AsyncSession, since: dt.datetime, limit: int = TOP_TECHNIQUES_LIMIT
) -> list[dict[str, Any]]:
    technique = func.unnest(Alert.attack_techniques).table_valued("value").render_derived(name="technique")
    counts = (
        select(technique.c.value.label("id"), func.count().label("n"))
        .select_from(Alert)
        .join(technique, true())
        .where(Alert.created_at >= since)
        .group_by(technique.c.value)
        .subquery()
    )
    rows = await session.execute(
        select(counts.c.id, AttackTechnique.name, counts.c.n)
        .outerjoin(AttackTechnique, AttackTechnique.id == counts.c.id)
        .order_by(counts.c.n.desc(), counts.c.id)
        .limit(limit)
    )
    return [{"id": row.id, "name": row.name, "count": int(row.n)} for row in rows]
