"""Vulnerability counters shared by ``GET /vulnerabilities/stats`` and the dashboard summary.

* ``kev_total``: CVEs in the CISA KEV catalogue.
* ``kev_added_7d``: KEV listings dated within the last 7 days (today included; the day 7 days ago is not).
* ``open_matches``: asset matches with status ``open``.
* ``critical_open_matches``: open matches whose platform risk (``app.core.risk.score_vulnerability``: CVSS, asset
  criticality, KEV and ransomware bonus) is ``critical``.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.risk import score_vulnerability
from app.models import Asset, Vulnerability, VulnerabilityMatch
from app.vulns.schemas import VulnStats

KEV_RECENT_DAYS = 7


async def vulnerability_stats(session: AsyncSession, now: dt.datetime) -> VulnStats:
    recent = now.astimezone(dt.UTC).date() - dt.timedelta(days=KEV_RECENT_DAYS)
    kev_total, kev_recent = (
        await session.execute(
            select(
                func.count().filter(Vulnerability.kev.is_(True)),
                func.count().filter(Vulnerability.kev.is_(True), Vulnerability.kev_date_added > recent),
            ).select_from(Vulnerability)
        )
    ).one()
    open_rows = (
        await session.execute(
            select(Vulnerability.cvss_score, Vulnerability.kev, Vulnerability.kev_ransomware, Asset.criticality)
            .select_from(VulnerabilityMatch)
            .join(Vulnerability, Vulnerability.cve_id == VulnerabilityMatch.cve_id)
            .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
            .where(VulnerabilityMatch.status == "open")
        )
    ).all()
    critical = sum(
        1
        for cvss, kev, ransomware, criticality in open_rows
        if score_vulnerability(
            cvss=float(cvss) if cvss is not None else None,
            criticality=criticality,
            kev=bool(kev),
            ransomware_known=ransomware == "Known",
        ).severity
        == "critical"
    )
    return VulnStats(
        kev_total=kev_total, kev_added_7d=kev_recent, open_matches=len(open_rows), critical_open_matches=critical
    )
