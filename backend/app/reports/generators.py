"""Report data: aggregate queries per report type over the half-open period ``[period_start, period_end)``.

Default templates carry no personal data: alert titles are e-mail-masked, IOC values are listed only for
TLP:CLEAR/GREEN/AMBER (TLP:AMBER+STRICT and TLP:RED are counted, never listed), and ``breach_exposure`` is
aggregates only (no e-mail addresses at all, not even masked; sensitive breaches are never named).
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Text, and_, case, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.risk import SEVERITIES, severity_rank
from app.models import Alert, Asset, AuditLog, Breach, Exposure, Ioc, Vulnerability, VulnerabilityMatch, utcnow
from app.models.alerting import OPEN_ALERT_STATUSES
from app.outputs.sanitize import mask_emails

DEFAULT_PERIOD = dt.timedelta(days=7)
MAX_ROWS = 1000
TOP_ROWS = 25
OPEN_EXPOSURE_STATUSES = ("new", "triaged", "reset_requested")
LISTABLE_TLP = ("clear", "green", "amber")
SEVERITY_ORDER = tuple(reversed(SEVERITIES))  # critical first
TITLES = {
    "executive_summary": "Executive summary",
    "alert_digest": "Alert digest",
    "ioc_digest": "IOC digest",
    "kev_exposure": "KEV exposure",
    "breach_exposure": "Breach exposure",
}


@dataclass
class Table:
    title: str
    columns: list[str]
    rows: list[list[Any]]
    note: str | None = None


@dataclass
class ReportData:
    report_type: str
    title: str
    period_start: dt.datetime
    period_end: dt.datetime
    generated_at: dt.datetime
    report_id: uuid.UUID | None = None
    kpis: list[tuple[str, Any]] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def row_count(self) -> int:
        return sum(len(t.rows) for t in self.tables)


@dataclass(frozen=True)
class Period:
    start: dt.datetime
    end: dt.datetime

    def contains(self, column: Any) -> Any:
        return and_(column >= self.start, column < self.end)

    def contains_date(self, column: Any) -> Any:
        """Calendar days touched by the period (``end`` exclusive, so a midnight end excludes that day)."""
        last_day = (self.end - dt.timedelta(microseconds=1)).date()
        return and_(column >= self.start.date(), column <= last_day)


Generator = Callable[[AsyncSession, ReportData, Period, dict[str, Any]], Awaitable[None]]


def _hours(seconds: Any) -> float | None:
    return None if seconds is None else round(float(seconds) / 3600, 2)


def _min_rank(filters: dict[str, Any]) -> int:
    severity = filters.get("min_severity")
    return severity_rank(severity) if severity in SEVERITIES else 0


def _severity_at_least(filters: dict[str, Any]) -> Any:
    allowed = [s for s in SEVERITIES if severity_rank(s) >= _min_rank(filters)]
    return Alert.severity.in_(allowed)


async def _counts(session: AsyncSession, column: Any, *where: Any) -> dict[Any, int]:
    stmt = select(column, func.count()).where(*where).group_by(column)
    return {key: int(n) for key, n in (await session.execute(stmt)).all()}


def _ts(value: dt.datetime | None) -> str:
    return value.astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M") if value else ""


async def _mtta_seconds(session: AsyncSession, period: Period) -> float | None:
    first_move = (
        select(AuditLog.target_id.label("alert_id"), func.min(AuditLog.ts).label("ts"))
        .where(
            AuditLog.action == "alert.transition",
            AuditLog.target_type == "alert",
            AuditLog.details["from"].astext == "new",
        )
        .group_by(AuditLog.target_id)
        .subquery()
    )
    stmt = (
        select(func.avg(func.extract("epoch", first_move.c.ts - Alert.created_at)))
        .select_from(Alert)
        .join(first_move, first_move.c.alert_id == cast(Alert.id, Text))
        .where(period.contains(Alert.created_at))
    )
    return await session.scalar(stmt)


async def _mttr_seconds(session: AsyncSession, period: Period) -> float | None:
    stmt = select(func.avg(func.extract("epoch", Alert.resolved_at - Alert.created_at))).where(
        period.contains(Alert.created_at), Alert.resolved_at.is_not(None)
    )
    return await session.scalar(stmt)


# --------------------------------------------------------------------------- executive summary


async def executive_summary(session: AsyncSession, data: ReportData, period: Period, filters: dict[str, Any]) -> None:
    in_period = period.contains(Alert.created_at)
    created = await _counts(session, Alert.severity, in_period)
    open_now = await _counts(
        session, Alert.severity, Alert.status.in_(OPEN_ALERT_STATUSES), Alert.created_at < period.end
    )
    by_status = await _counts(session, Alert.status, in_period)
    new_kev = await session.scalar(
        select(func.count())
        .select_from(Vulnerability)
        .where(Vulnerability.kev.is_(True), period.contains_date(Vulnerability.kev_date_added))
    )
    open_matches = await session.scalar(
        select(func.count()).select_from(VulnerabilityMatch).where(VulnerabilityMatch.status == "open")
    )
    iocs = await _counts(session, Ioc.type, period.contains(Ioc.created_at))
    exposures = await _counts(session, Exposure.severity, Exposure.status.in_(OPEN_EXPOSURE_STATUSES))
    data.kpis = [
        ("Alerts created", sum(created.values())),
        ("Open alerts (now)", sum(open_now.values())),
        ("MTTA (hours)", _hours(await _mtta_seconds(session, period))),
        ("MTTR (hours)", _hours(await _mttr_seconds(session, period))),
        ("New KEV entries", int(new_kev or 0)),
        ("Open vulnerability matches", int(open_matches or 0)),
        ("IOCs ingested", sum(iocs.values())),
        ("Open exposures", sum(exposures.values())),
    ]
    top = (
        await session.execute(
            select(Alert.created_at, Alert.severity, Alert.risk_score, Alert.title, Alert.status)
            .where(in_period, _severity_at_least(filters))
            .order_by(Alert.risk_score.desc(), Alert.created_at.desc(), Alert.id)
            .limit(10)
        )
    ).all()
    data.tables = [
        Table(
            "Alerts by severity",
            ["Severity", "Created in period", "Open (now)"],
            [[s, created.get(s, 0), open_now.get(s, 0)] for s in SEVERITY_ORDER],
        ),
        Table("Alerts by status", ["Status", "Alerts"], sorted(([k, v] for k, v in by_status.items()), key=str)),
        Table("IOC ingest by type", ["Type", "IOCs"], sorted([k, v] for k, v in iocs.items())),
        Table(
            "Open exposures by severity",
            ["Severity", "Exposures"],
            [[s, exposures[s]] for s in SEVERITY_ORDER if s in exposures],
        ),
        Table(
            "Top alerts by risk",
            ["Created", "Severity", "Risk", "Title", "Status"],
            [[_ts(r.created_at), r.severity, r.risk_score, mask_emails(r.title), r.status] for r in top],
        ),
    ]
    data.notes.append(
        "MTTA: time from creation to the first status change out of 'new' (audit log). MTTR: time to resolution."
    )


# --------------------------------------------------------------------------- alert digest


async def alert_digest(session: AsyncSession, data: ReportData, period: Period, filters: dict[str, Any]) -> None:
    where = (period.contains(Alert.created_at), _severity_at_least(filters))
    counts = await _counts(session, Alert.severity, *where)
    rows = (
        await session.execute(
            select(Alert, Asset.value)
            .outerjoin(Asset, Asset.id == Alert.asset_id)
            .where(*where)
            .order_by(Alert.created_at.desc(), Alert.id)
            .limit(MAX_ROWS)
        )
    ).all()
    total = sum(counts.values())
    data.kpis = [("Alerts created", total)] + [(s.capitalize(), counts.get(s, 0)) for s in SEVERITY_ORDER]
    data.tables = [
        Table(
            "Alerts",
            ["Created", "Severity", "Risk", "Status", "Event type", "Title", "Asset", "ATT&CK", "Occurrences"],
            [
                [
                    _ts(alert.created_at),
                    alert.severity,
                    alert.risk_score,
                    alert.status,
                    alert.event_type,
                    mask_emails(alert.title),
                    asset_value or "",
                    ", ".join(alert.attack_techniques or []),
                    alert.occurrences,
                ]
                for alert, asset_value in rows
            ],
            note=f"Showing the newest {MAX_ROWS} of {total} alerts." if total > MAX_ROWS else None,
        )
    ]


# --------------------------------------------------------------------------- ioc digest


async def ioc_digest(session: AsyncSession, data: ReportData, period: Period, filters: dict[str, Any]) -> None:
    new = period.contains(Ioc.created_at)
    by_type = await _counts(session, Ioc.type, new)
    threat = func.unnest(Ioc.threat_types).label("threat_type")
    family = func.unnest(Ioc.malware_families).label("family")
    threats = (
        await session.execute(
            select(threat, func.count()).where(new).group_by(threat).order_by(func.count().desc(), threat).limit(10)
        )
    ).all()
    families = (
        await session.execute(
            select(family, func.count()).where(new).group_by(family).order_by(func.count().desc(), family).limit(10)
        )
    ).all()
    active = await session.scalar(select(func.count()).select_from(Ioc).where(Ioc.status == "active"))
    withheld = await session.scalar(select(func.count()).select_from(Ioc).where(new, Ioc.tlp.not_in(LISTABLE_TLP)))
    top = (
        await session.execute(
            select(Ioc)
            .where(new, Ioc.tlp.in_(LISTABLE_TLP))
            .order_by(Ioc.confidence.desc(), Ioc.last_seen.desc(), Ioc.id)
            .limit(TOP_ROWS)
        )
    ).scalars()
    data.kpis = [
        ("New IOCs", sum(by_type.values())),
        ("Active IOCs (now)", int(active or 0)),
        ("Restricted TLP (not listed)", int(withheld or 0)),
    ]
    data.tables = [
        Table("New IOCs by type", ["Type", "IOCs"], sorted([k, v] for k, v in by_type.items())),
        Table("Top threat types", ["Threat type", "IOCs"], [[k, int(v)] for k, v in threats]),
        Table("Top malware families", ["Malware family", "IOCs"], [[k, int(v)] for k, v in families]),
        Table(
            "Highest-confidence new IOCs",
            ["Type", "Value", "Confidence", "TLP", "Threat types", "Malware families", "Last seen"],
            [
                [
                    i.type,
                    i.value,
                    i.confidence,
                    i.tlp,
                    ", ".join(i.threat_types or []),
                    ", ".join(i.malware_families or []),
                    _ts(i.last_seen),
                ]
                for i in top
            ],
            note="IOCs marked TLP:AMBER+STRICT or TLP:RED are counted but never listed.",
        ),
    ]


# --------------------------------------------------------------------------- KEV exposure


async def kev_exposure(session: AsyncSession, data: ReportData, period: Period, filters: dict[str, Any]) -> None:
    open_kev = and_(VulnerabilityMatch.status == "open", Vulnerability.kev.is_(True))
    rows = (
        await session.execute(
            select(Vulnerability, func.count(VulnerabilityMatch.id), func.array_agg(Asset.value))
            .join(VulnerabilityMatch, VulnerabilityMatch.cve_id == Vulnerability.cve_id)
            .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
            .where(open_kev)
            .group_by(Vulnerability.cve_id)
            .order_by(Vulnerability.kev_due_date.asc().nulls_last(), Vulnerability.cvss_score.desc().nulls_last())
            .limit(MAX_ROWS)
        )
    ).all()
    added = await session.scalar(
        select(func.count())
        .select_from(Vulnerability)
        .where(Vulnerability.kev.is_(True), period.contains_date(Vulnerability.kev_date_added))
    )
    today = data.generated_at.date()

    def assets(values: list[str]) -> str:
        values = sorted(set(values))
        return ", ".join(values[:5]) + (f" (+{len(values) - 5} more)" if len(values) > 5 else "")

    table_rows = [
        [
            v.cve_id,
            v.kev_name or "",
            " / ".join(x for x in (v.kev_vendor, v.kev_product) if x),
            float(v.cvss_score) if v.cvss_score is not None else None,
            v.kev_date_added,
            int(n),
            v.kev_due_date,
            v.kev_ransomware or "",
            assets(list(values or [])),
        ]
        for v, n, values in rows
    ]
    data.kpis = [
        ("KEV CVEs with open matches", len(rows)),
        ("Open KEV matches", sum(int(n) for _, n, _ in rows)),
        ("Past CISA due date", sum(1 for v, _, _ in rows if v.kev_due_date and v.kev_due_date < today)),
        ("Known ransomware use", sum(1 for v, _, _ in rows if (v.kev_ransomware or "").lower() == "known")),
        ("Added to KEV in period", int(added or 0)),
    ]
    data.tables = [
        Table(
            "KEV CVEs with open matches",
            [
                "CVE",
                "Vulnerability",
                "Vendor / product",
                "CVSS",
                "Added to KEV",
                "Open matches",
                "CISA due date",
                "Ransomware use",
                "Affected assets",
            ],
            table_rows,
        )
    ]


# --------------------------------------------------------------------------- breach exposure (aggregates only)


async def breach_exposure(session: AsyncSession, data: ReportData, period: Period, filters: dict[str, Any]) -> None:
    detected = period.contains(Exposure.first_detected_at)
    is_open = Exposure.status.in_(OPEN_EXPOSURE_STATUSES)
    label = case((Breach.is_sensitive.is_(True), "Sensitive breach (name withheld)"), else_=Breach.name)
    per_breach = (
        await session.execute(
            select(label.label("breach"), func.count(), func.count().filter(is_open))
            .select_from(Exposure)
            .join(Breach, Breach.name == Exposure.breach_name)
            .where(detected)
            .group_by("breach")
            .order_by(func.count().desc(), "breach")
        )
    ).all()
    by_severity = await _counts(session, Exposure.severity, detected)
    by_status = await _counts(session, Exposure.status, detected)
    open_total = await session.scalar(select(func.count()).select_from(Exposure).where(is_open))
    assets = await session.scalar(select(func.count(func.distinct(Exposure.asset_id))).where(detected))
    data.kpis = [
        ("Detected in period", sum(by_status.values())),
        ("Open (all time)", int(open_total or 0)),
        ("Breaches involved", len(per_breach)),
        ("Monitored domains affected", int(assets or 0)),
    ]
    data.tables = [
        Table("Exposures by breach", ["Breach", "Exposures", "Open"], [[b, int(n), int(o)] for b, n, o in per_breach]),
        Table(
            "Exposures by severity",
            ["Severity", "Exposures"],
            [[s, by_severity[s]] for s in SEVERITY_ORDER if s in by_severity],
        ),
        Table("Exposures by status", ["Status", "Exposures"], [[k, v] for k, v in sorted(by_status.items())]),
    ]
    data.notes.append(
        "Aggregates only: this report never contains e-mail addresses (not even masked); sensitive breaches are "
        "counted without their names."
    )


GENERATORS: dict[str, Generator] = {
    "executive_summary": executive_summary,
    "alert_digest": alert_digest,
    "ioc_digest": ioc_digest,
    "kev_exposure": kev_exposure,
    "breach_exposure": breach_exposure,
}


def default_period(now: dt.datetime | None = None) -> tuple[dt.datetime, dt.datetime]:
    end = now or utcnow()
    return end - DEFAULT_PERIOD, end


async def build(
    session: AsyncSession,
    report_type: str,
    *,
    period_start: dt.datetime | None = None,
    period_end: dt.datetime | None = None,
    filters: dict[str, Any] | None = None,
    report_id: uuid.UUID | None = None,
    generated_at: dt.datetime | None = None,
) -> ReportData:
    generator = GENERATORS.get(report_type)
    if generator is None:
        raise ValueError(f"unknown report type {report_type!r}")
    generated_at = generated_at or utcnow()
    end = period_end or generated_at
    start = period_start or end - DEFAULT_PERIOD
    data = ReportData(
        report_type=report_type,
        title=TITLES[report_type],
        period_start=start,
        period_end=end,
        generated_at=generated_at,
        report_id=report_id,
    )
    await generator(session, data, Period(start, end), dict(filters or {}))
    return data


__all__ = ["GENERATORS", "TITLES", "ReportData", "Table", "build", "default_period"]
