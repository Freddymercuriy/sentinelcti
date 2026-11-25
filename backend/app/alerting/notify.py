"""Notification fan-out for alerts.

CONTRACT (alert engine -> outputs):
    After the engine creates a NEW alert (not a dedup increment) it calls, inside the same transaction,
        notifications = await enqueue_for_alert(session, alert, rule)
    which creates one ``Notification`` row (status ``pending``) per enabled channel in ``rule.channel_ids``
    whose ``min_severity`` <= ``alert.severity``. Delivery is asynchronous (Celery sweeper with retries).

This file is owned by the outputs module, which replaces the placeholder body below.
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Alert, AlertRule, Notification


async def enqueue_for_alert(session: AsyncSession, alert: Alert, rule: AlertRule | None) -> list[Notification]:
    """Placeholder until the outputs module lands: no channels, no notifications."""
    return []
