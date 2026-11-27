"""Exposure counters shared by ``GET /exposures/stats`` and the dashboard summary (``app.alerting.dashboard``).

* ``open``: exposures that still need action, status ``new`` | ``triaged`` | ``reset_requested`` (the dashboard's
  ``OPEN_EXPOSURE_STATUSES``).
* ``new_7d``: exposures first detected in the last 7 days (``first_detected_at >= now - 7 days``), any status.
* ``by_status``: every exposure, zero-filled over all statuses.
* ``by_severity``: the open exposures, zero-filled (so it sums to ``open``).
* ``top_breaches``: exposure count per breach over all statuses, highest first (ties by name), top 10. Without
  ``include_sensitive`` every sensitive breach is folded into one ``restricted`` entry, so neither names nor the
  number of distinct sensitive breaches leak.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.exposure.schemas import RESTRICTED_NAME, RESTRICTED_TITLE, ExposureStats, TopBreach
from app.exposure.workflow import OPEN_STATUSES
from app.models import Breach, Exposure
from app.models.exposure import EXPOSURE_STATUSES, SEVERITIES

RECENT_DAYS = 7
TOP_BREACHES = 10


async def exposure_stats(
    session: AsyncSession, now: dt.datetime, *, include_sensitive: bool = False, top: int = TOP_BREACHES
) -> ExposureStats:
    since = now - dt.timedelta(days=RECENT_DAYS)
    is_open = Exposure.status.in_(OPEN_STATUSES)
    open_count, recent = (
        await session.execute(
            select(func.count().filter(is_open), func.count().filter(Exposure.first_detected_at >= since)).select_from(
                Exposure
            )
        )
    ).one()
    by_status: dict[str, int] = dict.fromkeys(EXPOSURE_STATUSES, 0)
    for status, count in await session.execute(select(Exposure.status, func.count()).group_by(Exposure.status)):
        by_status[status] = count
    by_severity: dict[str, int] = dict.fromkeys(SEVERITIES, 0)
    open_rows = await session.execute(
        select(Exposure.severity, func.count()).where(is_open).group_by(Exposure.severity)
    )
    for severity, count in open_rows:
        by_severity[severity] = count

    per_breach = await session.execute(
        select(Breach.name, Breach.title, Breach.is_sensitive, func.count())
        .join(Exposure, Exposure.breach_name == Breach.name)
        .group_by(Breach.name, Breach.title, Breach.is_sensitive)
    )
    buckets: dict[str, TopBreach] = {}
    for name, title, sensitive, count in per_breach:
        if sensitive and not include_sensitive:
            name, title = RESTRICTED_NAME, RESTRICTED_TITLE
        bucket = buckets.setdefault(name, TopBreach(name=name, title=title, count=0))
        bucket.count += count
    ranked = sorted(buckets.values(), key=lambda b: (-b.count, b.name.lower()))[:top]
    return ExposureStats(
        open=open_count, new_7d=recent, by_status=by_status, by_severity=by_severity, top_breaches=ranked
    )
