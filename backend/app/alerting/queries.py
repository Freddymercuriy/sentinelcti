"""Read-side queries shared by the engine (realtime payloads) and the API."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting.schemas import AlertDetail, AlertSummary, AssetRef, NotificationOut, RuleRef, TimelineEntry, UserRef
from app.models import Alert, AlertRule, Asset, AuditLog, Notification, NotificationChannel, User

TIMELINE_LIMIT = 200  # most recent audit entries shown on an alert


def summary_select() -> Any:
    return (
        select(Alert, AlertRule.name, Asset.value, Asset.criticality, User.display_name)
        .outerjoin(AlertRule, AlertRule.id == Alert.rule_id)
        .outerjoin(Asset, Asset.id == Alert.asset_id)
        .outerjoin(User, User.id == Alert.assignee_id)
    )


def to_summary(
    alert: Alert,
    rule_name: str | None,
    asset_value: str | None,
    asset_criticality: int | None,
    assignee_name: str | None,
) -> AlertSummary:
    return AlertSummary(
        id=alert.id,
        title=alert.title,
        severity=alert.severity,
        risk_score=alert.risk_score,
        status=alert.status,
        event_type=alert.event_type,
        rule=RuleRef(id=alert.rule_id, name=rule_name or "") if alert.rule_id else None,
        asset=(
            AssetRef(
                id=alert.asset_id,
                value=asset_value or "",
                criticality=alert.asset_criticality if alert.asset_criticality is not None else asset_criticality,
            )
            if alert.asset_id
            else None
        ),
        attack_techniques=list(alert.attack_techniques or []),
        tags=list(alert.tags or []),
        occurrences=alert.occurrences,
        first_seen_at=alert.first_seen_at,
        last_seen_at=alert.last_seen_at,
        assignee=UserRef(id=alert.assignee_id, display_name=assignee_name) if alert.assignee_id else None,
        created_at=alert.created_at,
    )


async def load_summary(session: AsyncSession, alert_id: uuid.UUID) -> AlertSummary | None:
    row = (await session.execute(summary_select().where(Alert.id == alert_id))).first()
    return None if row is None else to_summary(*row)


async def load_detail(session: AsyncSession, alert_id: uuid.UUID) -> AlertDetail | None:
    """``AlertSummary`` + scoring/evidence, notifications joined to channels and the audit timeline."""
    row = (await session.execute(summary_select().where(Alert.id == alert_id))).first()
    if row is None:
        return None
    alert: Alert = row[0]
    notifications = (
        await session.execute(
            select(Notification, NotificationChannel.name, NotificationChannel.type)
            .join(NotificationChannel, NotificationChannel.id == Notification.channel_id)
            .where(Notification.alert_id == alert_id)
            .order_by(Notification.created_at, Notification.id)
        )
    ).all()
    timeline = (
        await session.execute(
            select(AuditLog.ts, AuditLog.action, AuditLog.actor_display, AuditLog.outcome, AuditLog.details)
            .where(AuditLog.target_type == "alert", AuditLog.target_id == str(alert_id))
            .order_by(AuditLog.id.desc())
            .limit(TIMELINE_LIMIT)
        )
    ).all()
    return AlertDetail(
        **to_summary(*row).model_dump(),
        summary=alert.summary,
        score_breakdown=alert.score_breakdown or {},
        cvss_score=None if alert.cvss_score is None else float(alert.cvss_score),
        entity_type=alert.entity_type,
        entity_id=alert.entity_id,
        evidence=alert.evidence or {},
        notifications=[
            NotificationOut(
                channel_id=n.channel_id,
                channel_name=name,
                channel_type=channel_type,
                status=n.status,
                attempts=n.attempts,
                sent_at=n.sent_at,
                last_error=n.last_error,
            )
            for n, name, channel_type in notifications
        ],
        timeline=[
            TimelineEntry(ts=t.ts, action=t.action, actor_display=t.actor_display, outcome=t.outcome, details=t.details)
            for t in reversed(timeline)
        ],
    )
