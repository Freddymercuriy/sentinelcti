"""The ``vulnerability`` sink (registered in ``app.vulns.connectors``).

* Upsert per CVE that merges only what an observation provides (``None`` means "not provided"), so NVD and
  CISA KEV each fill their subset. NVD is authoritative for CVE facts: other sources (KEV) only fill an empty
  ``description``/``cwe_ids`` and never replace NVD's. ``kev`` is never reverted by a ``None``.
* ``stix`` holds a STIX 2.1 Vulnerability SDO; its ``modified`` moves only when the row actually changed.
* Events, in the runner's transaction: ``vuln.created`` for new CVEs and ``vuln.kev_added`` when ``kev`` first
  becomes true (a CVE that is new *and* in KEV gets both). The batch's CVEs are then matched against the
  asset software inventory (``vuln.asset_match``, see ``app.vulns.matching``).
* Counts: ``created`` new CVEs, ``updated`` CVEs whose stored data changed, ``rejected`` malformed
  observations (CVE id or CVSS score out of format); unchanged re-deliveries count as neither.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
from collections.abc import Sequence
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import emit
from app.feeds.base import SinkContext, SinkCounts, VulnerabilityObservation
from app.models import Vulnerability
from app.vulns.common import CVE_ID
from app.vulns.matching import match_vulnerabilities
from app.vulns.payloads import kev_payload, vuln_payload
from app.vulns.stix import stix_vulnerability

AUTHORITATIVE_SOURCE = "nvd"
KEV_ANNOUNCE_DAYS = 14  # vuln.kev_added only for CVEs CISA listed this recently (see _recently_listed)
FILL_ONLY_FIELDS = frozenset({"description", "cwe_ids"})  # for every source except NVD
_FIELDS = tuple(f.name for f in dataclasses.fields(VulnerabilityObservation) if f.name != "cve_id")
_LIST_FIELDS = frozenset({"cwe_ids", "cpe_criteria", "reference_urls"})


def _is_valid(obs: VulnerabilityObservation) -> bool:
    if not isinstance(obs.cve_id, str) or not CVE_ID.match(obs.cve_id):
        return False
    return obs.cvss_score is None or Decimal(0) <= obs.cvss_score <= Decimal(10)


def _stored_form(name: str, value: Any) -> Any:
    if name in _LIST_FIELDS:
        return [dict(item) if isinstance(item, dict) else item for item in value]
    return value


def _merge(row: Vulnerability, obs: VulnerabilityObservation, fill_only: frozenset[str]) -> bool:
    """Copy the provided fields of ``obs`` onto ``row``; returns whether anything changed."""
    changed = False
    for name in _FIELDS:
        value = getattr(obs, name)
        if value is None:
            continue
        current = getattr(row, name)
        if name in fill_only and current:
            continue
        value = _stored_form(name, value)
        if current != value:
            setattr(row, name, value)
            changed = True
    return changed


async def _announce(session: AsyncSession, event_type: str, row: Vulnerability, payload: dict[str, Any]) -> None:
    await emit(session, event_type, entity_type="vulnerability", entity_id=row.cve_id, payload=payload)


def _recently_listed(row: Vulnerability, now: dt.datetime) -> bool:
    """A KEV listing is news only when recent, so the first catalogue sync (~1,800 CVEs) does not flood alerting."""
    if row.kev_date_added is None:
        return True
    return row.kev_date_added >= now.astimezone(dt.UTC).date() - dt.timedelta(days=KEV_ANNOUNCE_DAYS)


def _new_row(cve_id: str) -> Vulnerability:
    return Vulnerability(cve_id=cve_id, kev=False, cwe_ids=[], cpe_criteria=[], reference_urls=[], stix={})


async def vulnerability_sink(ctx: SinkContext, items: Sequence[VulnerabilityObservation]) -> SinkCounts:
    counts = SinkCounts()
    valid: list[VulnerabilityObservation] = []
    for obs in items:
        if _is_valid(obs):
            valid.append(obs)
        else:
            counts.rejected += 1
    if not valid:
        return counts

    session = ctx.session
    ids = list(dict.fromkeys(obs.cve_id for obs in valid))
    rows: dict[str, Vulnerability] = {
        row.cve_id: row for row in await session.scalars(select(Vulnerability).where(Vulnerability.cve_id.in_(ids)))
    }
    was_kev = {cve_id: bool(row.kev) for cve_id, row in rows.items()}
    created: set[str] = set()
    changed: set[str] = set()
    fill_only = frozenset() if ctx.source.key == AUTHORITATIVE_SOURCE else FILL_ONLY_FIELDS
    for obs in valid:
        row = rows.get(obs.cve_id)
        if row is None:
            row = rows[obs.cve_id] = _new_row(obs.cve_id)
            session.add(row)
            created.add(obs.cve_id)
        if _merge(row, obs, fill_only):
            changed.add(obs.cve_id)

    for cve_id in ids:
        row = rows[cve_id]
        if cve_id in changed or not row.stix:
            row.stix = stix_vulnerability(row, now=ctx.now, previous=row.stix or None)
        if cve_id in created:
            await _announce(session, "vuln.created", row, vuln_payload(row))
        if row.kev and not was_kev.get(cve_id, False) and _recently_listed(row, ctx.now):
            await _announce(session, "vuln.kev_added", row, kev_payload(row))
    await session.flush()
    await match_vulnerabilities(session, [rows[cve_id] for cve_id in ids], now=ctx.now)

    counts.created += len(created)
    counts.updated += len(changed - created)
    return counts
