"""Dashboard aggregates for ``GET /dashboard/summary`` and ``GET /dashboard/timeseries`` (docs/API.md).

Plain aggregate SQL over the tables each module owns: alerts, iocs, vulnerabilities, vulnerability_matches,
exposures, feed_sources (+ integrations for key presence). Definitions, kept identical to the module
``/stats`` endpoints where those exist:

* alerts: ``open_by_severity`` counts new | acknowledged | in_progress, zero-filled; ``new_24h`` counts alerts
  created in the last 24 h, any status (shared with ``GET /alerts/stats`` via ``app.alerting.stats``).
* iocs: ``active`` = status ``active`` (the expiry job flips expired rows); ``by_type`` splits the active
  count, zero-filled; ``new_24h`` = IOCs whose ``first_seen`` is in the last 24 h, any status.
* vulns: ``kev_total`` = KEV CVEs; ``kev_added_7d`` = ``kev_date_added`` on or after the UTC date 7 days ago;
  ``open_matches`` = matches with status ``open``; ``critical_open_matches`` = open matches on a CVE with
  CVSS >= 9.0 (the v3/v4 "critical" band).
* exposures: ``open`` = new | triaged | reset_requested (still needs action); ``new_7d`` = first detected in the
  last 7 days, any status.
* feeds: one entry per ``feed_sources`` row ordered by key, status per ``feed_status``.

Timeseries points are UTC calendar days, oldest first, ending today (UTC), zero-filled, with breakdown keys
zero-filled from the enum (``kev`` has none). Rows are bucketed with ``timezone('UTC', ts)::date`` so the result
does not depend on the database session ``TimeZone``. Counted per day: alerts by ``created_at``, IOCs by
``first_seen``, exposures by ``first_detected_at`` and KEV entries by ``kev_date_added``.
"""

from __future__ import annotations

import datetime as dt
from decimal import Decimal
from typing import Any

from sqlalchemy import Date, Select, cast, func, literal_column, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting import stats
from app.alerting.schemas import (
    DashboardAlerts,
    DashboardExposures,
    DashboardIocs,
    DashboardSummary,
    DashboardVulns,
    FeedHealth,
    FeedStatus,
    Timeseries,
    TimeseriesMetric,
    TimeseriesPoint,
)
from app.models import Alert, Exposure, FeedSource, Integration, Ioc, Vulnerability, VulnerabilityMatch
from app.models.alerting import SEVERITIES
from app.models.exposure import SEVERITIES as EXPOSURE_SEVERITIES
from app.models.intel import IOC_TYPES

OPEN_EXPOSURE_STATUSES = ("new", "triaged", "reset_requested")
CRITICAL_CVSS = Decimal("9.0")
RECENT_HOURS = 24
RECENT_DAYS = 7
TIMESERIES_DEFAULT_DAYS = 14
TIMESERIES_MAX_DAYS = 90
BREAKDOWN_KEYS: dict[str, tuple[str, ...]] = {
    "alerts": SEVERITIES,
    "iocs": IOC_TYPES,
    "exposures": EXPOSURE_SEVERITIES,
    "kev": (),
}


def feed_status(
    *, enabled: bool, requires_key: bool, has_key: bool, last_run_at: dt.datetime | None, consecutive_failures: int
) -> FeedStatus:
    """``disabled`` > ``missing_key`` > ``never_run`` > ``failing`` > ``ok`` (the most actionable cause first)."""
    if not enabled:
        return "disabled"
    if requires_key and not has_key:
        return "missing_key"
    if last_run_at is None:
        return "never_run"
    if consecutive_failures > 0:
        return "failing"
    return "ok"


# --------------------------------------------------------------------------- summary


async def summary(session: AsyncSession, *, now: dt.datetime) -> DashboardSummary:
    return DashboardSummary(
        alerts=DashboardAlerts(
            open_by_severity=await stats.open_by_severity(session),
            new_24h=await stats.created_since(session, now - dt.timedelta(hours=RECENT_HOURS)),
        ),
        iocs=await _iocs(session, now),
        vulns=await _vulns(session, now),
        exposures=await _exposures(session, now),
        feeds=await _feeds(session),
        generated_at=now,
    )


async def _iocs(session: AsyncSession, now: dt.datetime) -> DashboardIocs:
    rows = await session.execute(select(Ioc.type, func.count()).where(Ioc.status == "active").group_by(Ioc.type))
    by_type = stats.zero_filled(IOC_TYPES, rows.all())
    since = now - dt.timedelta(hours=RECENT_HOURS)
    # first_seen <= last_seen, so the redundant bound lets Postgres narrow the scan with ix_iocs_last_seen.
    new = await session.scalar(
        select(func.count()).select_from(Ioc).where(Ioc.first_seen >= since, Ioc.last_seen >= since)
    )
    return DashboardIocs(active=sum(by_type.values()), new_24h=int(new or 0), by_type=by_type)


async def _vulns(session: AsyncSession, now: dt.datetime) -> DashboardVulns:
    kev_since = (now - dt.timedelta(days=RECENT_DAYS)).astimezone(dt.UTC).date()
    kev_total, kev_recent = (
        await session.execute(
            select(func.count(), func.count().filter(Vulnerability.kev_date_added >= kev_since))
            .select_from(Vulnerability)
            .where(Vulnerability.kev.is_(True))
        )
    ).one()
    open_matches, critical_open = (
        await session.execute(
            select(func.count(), func.count().filter(Vulnerability.cvss_score >= CRITICAL_CVSS))
            .select_from(VulnerabilityMatch)
            .join(Vulnerability, Vulnerability.cve_id == VulnerabilityMatch.cve_id)
            .where(VulnerabilityMatch.status == "open")
        )
    ).one()
    return DashboardVulns(
        kev_total=kev_total, kev_added_7d=kev_recent, open_matches=open_matches, critical_open_matches=critical_open
    )


async def _exposures(session: AsyncSession, now: dt.datetime) -> DashboardExposures:
    since = now - dt.timedelta(days=RECENT_DAYS)
    open_count, recent = (
        await session.execute(
            select(
                func.count().filter(Exposure.status.in_(OPEN_EXPOSURE_STATUSES)),
                func.count().filter(Exposure.first_detected_at >= since),
            ).select_from(Exposure)
        )
    ).one()
    return DashboardExposures(open=open_count, new_7d=recent)


async def _feeds(session: AsyncSession) -> list[FeedHealth]:
    # Same "usable key" test as app.core.integrations.get_secret, without decrypting anything.
    has_key = (Integration.enabled.is_(True) & Integration.secret_ciphertext.is_not(None)).label("has_key")
    rows = await session.execute(
        select(
            FeedSource.key,
            FeedSource.name,
            FeedSource.enabled,
            FeedSource.requires_key,
            FeedSource.last_run_at,
            FeedSource.last_success_at,
            FeedSource.consecutive_failures,
            has_key,
        )
        .outerjoin(Integration, Integration.name == FeedSource.integration_name)
        .order_by(FeedSource.key.collate("C"))
    )
    return [
        FeedHealth(
            key=row.key,
            name=row.name,
            status=feed_status(
                enabled=row.enabled,
                requires_key=row.requires_key,
                has_key=bool(row.has_key),
                last_run_at=row.last_run_at,
                consecutive_failures=row.consecutive_failures,
            ),
            last_success_at=row.last_success_at,
        )
        for row in rows
    ]


# --------------------------------------------------------------------------- timeseries

# metric -> (timestamptz column bucketed by UTC day, breakdown column)
_DAILY_SERIES: dict[str, tuple[Any, Any]] = {
    "alerts": (Alert.created_at, Alert.severity),
    "iocs": (Ioc.first_seen, Ioc.type),
    "exposures": (Exposure.first_detected_at, Exposure.severity),
}


def _midnight(day: dt.date) -> dt.datetime:
    return dt.datetime.combine(day, dt.time.min, tzinfo=dt.UTC)


def _daily_counts_stmt(metric: TimeseriesMetric, first: dt.date, last: dt.date) -> Select[Any, Any, Any]:
    if metric == "kev":
        day = Vulnerability.kev_date_added
        return (
            select(day, literal_column("NULL"), func.count())
            .where(Vulnerability.kev.is_(True), day >= first, day <= last)
            .group_by(day)
        )
    column, key = _DAILY_SERIES[metric]
    start, end = _midnight(first), _midnight(last + dt.timedelta(days=1))
    bucket = cast(func.timezone(literal_column("'UTC'"), column), Date).label("bucket")
    stmt = select(bucket, key, func.count()).where(column >= start, column < end).group_by(bucket, key)
    if metric == "iocs":
        stmt = stmt.where(Ioc.last_seen >= start)  # first_seen <= last_seen: lets ix_iocs_last_seen narrow the scan
    return stmt


async def timeseries(session: AsyncSession, metric: TimeseriesMetric, *, days: int, now: dt.datetime) -> Timeseries:
    if metric not in BREAKDOWN_KEYS:
        raise ValueError(f"unknown metric {metric!r}")
    if not 1 <= days <= TIMESERIES_MAX_DAYS:
        raise ValueError(f"days must be between 1 and {TIMESERIES_MAX_DAYS}")
    last = now.astimezone(dt.UTC).date()
    first = last - dt.timedelta(days=days - 1)
    keys = BREAKDOWN_KEYS[metric]
    breakdowns = {first + dt.timedelta(days=i): dict.fromkeys(keys, 0) for i in range(days)}
    totals = dict.fromkeys(breakdowns, 0)
    for day, key, count in await session.execute(_daily_counts_stmt(metric, first, last)):
        if day not in totals:
            continue
        totals[day] += count
        if keys:
            breakdowns[day][key] = breakdowns[day].get(key, 0) + count
    return Timeseries(
        metric=metric,
        days=days,
        points=[
            TimeseriesPoint(date=day, total=totals[day], breakdown=breakdown) for day, breakdown in breakdowns.items()
        ],
    )
