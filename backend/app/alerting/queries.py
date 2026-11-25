"""Read-side queries shared by the engine (realtime payloads) and the API."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting.schemas import AlertSummary, AssetRef, RuleRef, UserRef
from app.models import Alert, AlertRule, Asset, User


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
