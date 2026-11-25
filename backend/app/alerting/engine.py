"""Alert engine: turns outbox events into alerts (docs/ARCHITECTURE.md §3.3).

Per event (``process_event``, called by ``handlers.py`` inside the dispatcher's transaction + SAVEPOINT):

1. Load the enabled rules for the event type; nothing to do without rules.
2. Resolve the payload's ``asset_id`` (asset events only) and score the event once (``scoring``).
3. Build the flat condition context (payload + asset fields + ``risk_score``/``severity``).
4. For every rule whose (valid) conditions match:
   * apply the rule's ``severity_floor``/``severity_override``;
   * techniques = rule + payload + heuristic ids (union), validated against ``attack_techniques`` once synced;
   * fingerprint = ``sha256(f"{rule_id}|{entity key}")``;
   * an OPEN alert with that fingerprint seen within ``dedup_window_seconds`` absorbs the occurrence
     (``occurrences += 1``, ``last_seen_at = now``, severity/risk only ever escalate) -> ``alert.updated``;
   * otherwise a new alert is inserted inside a SAVEPOINT. ``uq_alerts_open_fingerprint`` allows a single
     open alert per fingerprint, so a concurrent insert (or an open alert last seen outside the window) raises
     ``IntegrityError`` and the occurrence falls back to the dedup path.
   * new alerts: ``notify.enqueue_for_alert``, audit ``alert.create`` (actor_type ``system``) and
     ``alert.created``.
5. Realtime messages carry ``AlertSummary`` data and are published only after the dispatcher's transaction
   commits (``realtime.publish_after_commit``).

Idempotency (at-least-once delivery): every alert keeps the ids of the events it absorbed in
``evidence["event_ids"]`` (the most recent ``MAX_EVENT_IDS``). A redelivered event already recorded on the
open alert, or on a closed alert for the same entity and fingerprint, is a no-op.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting import attack, conditions, notify, realtime, scoring, templates
from app.alerting.queries import load_summary
from app.core import audit
from app.core.risk import RiskResult, severity_rank
from app.models import Alert, AlertRule, Asset, EventOutbox, utcnow
from app.models.alerting import ALERT_EVENT_TYPES, OPEN_ALERT_STATUSES

logger = logging.getLogger(__name__)

MAX_EVENT_IDS = 50
OPEN_FINGERPRINT_INDEX = "uq_alerts_open_fingerprint"


@dataclass(frozen=True)
class AssetInfo:
    id: uuid.UUID
    value: str
    type: str
    criticality: int
    environment: str
    internet_facing: bool
    tags: list[str]

    def snapshot(self) -> dict[str, Any]:
        return {
            "criticality": self.criticality,
            "internet_facing": self.internet_facing,
            "environment": self.environment,
            "type": self.type,
            "tags": list(self.tags or []),
        }


@dataclass(frozen=True)
class Occurrence:
    """One event matched by one rule, fully scored."""

    event: EventOutbox
    payload: dict[str, Any]
    rule: AlertRule
    asset: AssetInfo | None
    risk: RiskResult
    severity: str
    breakdown: dict[str, Any]
    techniques: dict[str, str]
    fingerprint: str
    entity_type: str
    entity_id: str
    now: dt.datetime


async def process_event(session: AsyncSession, event: EventOutbox, *, now: dt.datetime | None = None) -> list[Alert]:
    """Evaluate the enabled rules for ``event``; returns the alerts created or updated."""
    event_type = event.event_type
    if event_type not in ALERT_EVENT_TYPES:
        return []
    rules = list(
        (
            await session.execute(
                select(AlertRule)
                .where(AlertRule.enabled.is_(True), AlertRule.event_type == event_type)
                .order_by(AlertRule.created_at, AlertRule.id)
            )
        ).scalars()
    )
    if not rules:
        return []
    payload = event.payload if isinstance(event.payload, dict) else {}
    asset = await load_asset(session, payload.get("asset_id")) if event_type in conditions.ASSET_EVENT_TYPES else None
    risk = scoring.score_event(event_type, payload, criticality=asset.criticality if asset else None)
    context = conditions.build_context(
        event_type,
        payload,
        asset=asset.snapshot() if asset else None,
        risk_score=risk.score,
        severity=risk.severity,
    )
    now = now or utcnow()
    touched: list[Alert] = []
    for rule in rules:
        if conditions.validate_conditions(event_type, rule.conditions):
            logger.warning("skipping alert rule with invalid conditions", extra={"rule_id": str(rule.id)})
            continue
        if not conditions.evaluate(rule.conditions, context):
            continue
        alert = await _apply(session, await _occurrence(session, event, payload, rule, asset, risk, now))
        if alert is not None:
            touched.append(alert)
    return touched


async def load_asset(session: AsyncSession, raw_id: Any) -> AssetInfo | None:
    """The asset an event refers to, or ``None`` when the id is missing, malformed or the asset is gone."""
    try:
        asset_id = uuid.UUID(str(raw_id))
    except ValueError:
        return None
    row = (
        await session.execute(
            select(
                Asset.id,
                Asset.value,
                Asset.type,
                Asset.criticality,
                Asset.environment,
                Asset.internet_facing,
                Asset.tags,
            ).where(Asset.id == asset_id)
        )
    ).first()
    return None if row is None else AssetInfo(*row)


async def _occurrence(
    session: AsyncSession,
    event: EventOutbox,
    payload: dict[str, Any],
    rule: AlertRule,
    asset: AssetInfo | None,
    risk: RiskResult,
    now: dt.datetime,
) -> Occurrence:
    severity, breakdown = scoring.apply_rule_severity(risk, floor=rule.severity_floor, override=rule.severity_override)
    candidates = scoring.candidate_techniques(
        event.event_type,
        payload,
        rule_techniques=rule.attack_techniques or [],
        internet_facing=bool(asset and asset.internet_facing),
    )
    entity_type, entity_id = templates.entity_ref(event.event_type, payload, fallback_id=event.entity_id)
    key = templates.entity_key(event.event_type, payload, fallback_id=event.entity_id)
    return Occurrence(
        event=event,
        payload=payload,
        rule=rule,
        asset=asset,
        risk=risk,
        severity=severity,
        breakdown=breakdown,
        techniques=await attack.keep_known(session, candidates),
        fingerprint=templates.fingerprint(rule.id, key),
        entity_type=entity_type,
        entity_id=entity_id,
        now=now,
    )


async def _open_alert(session: AsyncSession, fingerprint: str) -> Alert | None:
    stmt = (
        select(Alert)
        .where(Alert.fingerprint == fingerprint, Alert.status.in_(OPEN_ALERT_STATUSES))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return (await session.execute(stmt)).scalar_one_or_none()


def _seen(alert: Alert, event_id: int) -> bool:
    return event_id in (alert.evidence or {}).get("event_ids", [])


async def _closed_alert_saw(session: AsyncSession, occ: Occurrence) -> bool:
    stmt = (
        select(Alert.id)
        .where(
            Alert.entity_type == occ.entity_type,
            Alert.entity_id == occ.entity_id,
            Alert.fingerprint == occ.fingerprint,
            Alert.evidence["event_ids"].contains([occ.event.id]),
        )
        .limit(1)
    )
    return await session.scalar(stmt) is not None


def _is_open_fingerprint_conflict(exc: IntegrityError) -> bool:
    orig = exc.orig
    cause = getattr(orig, "__cause__", None)
    names = {getattr(orig, "constraint_name", None), getattr(cause, "constraint_name", None)}
    return OPEN_FINGERPRINT_INDEX in names or OPEN_FINGERPRINT_INDEX in str(orig)


async def _apply(session: AsyncSession, occ: Occurrence) -> Alert | None:
    existing = await _open_alert(session, occ.fingerprint)
    if existing is not None and _seen(existing, occ.event.id):
        return None  # redelivery of an event this alert already absorbed
    if existing is None and await _closed_alert_saw(session, occ):
        return None  # redelivery after the alert was closed: never resurrect it
    window_start = occ.now - dt.timedelta(seconds=occ.rule.dedup_window_seconds)
    if existing is not None and existing.last_seen_at >= window_start:
        return await _record_occurrence(session, existing, occ)
    try:
        async with session.begin_nested():
            alert = _new_alert(occ)
            session.add(alert)
            await session.flush()
    except IntegrityError as exc:
        if not _is_open_fingerprint_conflict(exc):
            raise
        existing = await _open_alert(session, occ.fingerprint)
        if existing is None:
            raise
        if _seen(existing, occ.event.id):
            return None
        return await _record_occurrence(session, existing, occ)
    await notify.enqueue_for_alert(session, alert, occ.rule)
    await audit.record(
        session,
        action="alert.create",
        actor_type="system",
        actor_display="alert engine",
        target_type="alert",
        target_id=str(alert.id),
        details={
            "rule_id": str(occ.rule.id),
            "rule_name": occ.rule.name,
            "event_type": occ.event.event_type,
            "event_id": occ.event.id,
            "entity_type": occ.entity_type,
            "entity_id": occ.entity_id,
            "severity": occ.severity,
            "risk_score": occ.risk.score,
        },
    )
    await _publish(session, "alert.created", alert)
    return alert


def _cvss(occ: Occurrence) -> Decimal | None:
    if occ.event.event_type not in scoring.VULN_EVENTS:
        return None
    cvss = scoring.cvss_of(occ.payload)
    return None if cvss is None else Decimal(f"{cvss:.1f}")


def _new_alert(occ: Occurrence) -> Alert:
    event_type = occ.event.event_type
    title, summary = templates.render(
        event_type,
        occ.payload,
        asset_value=occ.asset.value if occ.asset else None,
        asset_criticality=occ.asset.criticality if occ.asset else None,
    )
    evidence = templates.evidence(event_type, occ.payload)
    evidence["event_ids"] = [occ.event.id]
    evidence["attack_sources"] = dict(occ.techniques)
    return Alert(
        rule_id=occ.rule.id,
        event_type=event_type,
        title=title,
        summary=summary,
        severity=occ.severity,
        risk_score=occ.risk.score,
        score_breakdown=occ.breakdown,
        cvss_score=_cvss(occ),
        asset_id=occ.asset.id if occ.asset else None,
        asset_criticality=occ.asset.criticality if occ.asset else None,
        entity_type=occ.entity_type,
        entity_id=occ.entity_id,
        fingerprint=occ.fingerprint,
        status="new",
        attack_techniques=list(occ.techniques),
        tags=[],
        evidence=evidence,
        occurrences=1,
        first_seen_at=occ.now,
        last_seen_at=occ.now,
    )


async def _record_occurrence(session: AsyncSession, alert: Alert, occ: Occurrence) -> Alert:
    alert.occurrences += 1
    alert.last_seen_at = max(occ.now, alert.last_seen_at)
    if occ.risk.score > alert.risk_score:
        alert.risk_score = occ.risk.score
        alert.score_breakdown = occ.breakdown
        alert.cvss_score = _cvss(occ) or alert.cvss_score
    if severity_rank(occ.severity) > severity_rank(alert.severity):
        alert.severity = occ.severity
        alert.score_breakdown = {**(alert.score_breakdown or {}), "severity": occ.severity}
    added = [t for t in occ.techniques if t not in (alert.attack_techniques or [])]
    if added:
        alert.attack_techniques = [*(alert.attack_techniques or []), *added]
    evidence = dict(alert.evidence or {})
    evidence.update(templates.evidence(occ.event.event_type, occ.payload))
    evidence["event_ids"] = [*evidence.get("event_ids", []), occ.event.id][-MAX_EVENT_IDS:]
    evidence["attack_sources"] = {**evidence.get("attack_sources", {}), **{t: occ.techniques[t] for t in added}}
    alert.evidence = evidence
    await session.flush()
    await _publish(session, "alert.updated", alert)
    return alert


async def _publish(session: AsyncSession, event_type: str, alert: Alert) -> None:
    summary = await load_summary(session, alert.id)
    if summary is not None:
        realtime.publish_after_commit(session, event_type, summary.realtime())
