"""Outbox handlers of Module 8 (auto-discovered by ``app.core.events.load_handlers``).

``vuln.kev_added`` -> global-critical incident. When ``regional_settings.global_critical_enabled`` is true, a CVE that
CISA adds to KEV creates (or refreshes) one incident with ``global_critical=true``, category ``vulnerability``,
severity ``critical``, no countries and the CVE. It is linked to no item; its evidence is the internal CISA KEV
source (reliability A). Idempotent: a second delivery finds the incident by CVE and only moves ``last_seen_at``.
Regional reports that name the CVE later join the same incident through shared-CVE clustering. Runs inside the
dispatcher's transaction and never commits.
"""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import on
from app.models import EventOutbox, RegionalIncident, RegionalSettings, utcnow
from app.models.regional import MAX_TITLE
from app.regional.pipeline import cluster

_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


@on("vuln.kev_added")
async def kev_global_critical(session: AsyncSession, event: EventOutbox) -> None:
    settings = await session.get(RegionalSettings, 1)
    if settings is None or not settings.global_critical_enabled:
        return
    payload = event.payload or {}
    cve = str(payload.get("cve_id") or "").upper()
    if not _CVE.match(cve):
        return
    now = utcnow()
    await cluster.lock_clusters(session)
    incident = await session.scalar(
        select(RegionalIncident)
        .where(RegionalIncident.global_critical.is_(True), RegionalIncident.cves.contains([cve]))
        .order_by(RegionalIncident.created_at)
        .limit(1)
        .with_for_update()
    )
    if incident is None:
        name = " ".join(str(payload.get("kev_name") or "").split())
        incident = RegionalIncident(
            title=(f"CISA KEV: {cve}" + (f" ({name})" if name else ""))[:MAX_TITLE],
            category="vulnerability",
            severity="critical",
            countries=[],
            cves=[cve],
            global_critical=True,
            is_claim=False,
            first_seen_at=now,
            last_seen_at=now,
        )
        session.add(incident)
        await session.flush()
    else:
        incident.last_seen_at = now
    await cluster.refresh_incident(
        session, incident, now, retention_days=await cluster.incident_retention_days(session)
    )
