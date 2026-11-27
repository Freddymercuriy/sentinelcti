"""Notification fan-out for alerts.

CONTRACT (alert engine -> outputs):
    After the engine creates a NEW alert (not a dedup increment) it calls, inside the same transaction,
        notifications = await enqueue_for_alert(session, alert, rule)
    which creates one ``Notification`` row (status ``pending``) per enabled channel in ``rule.channel_ids``
    whose ``min_severity`` <= ``alert.severity``. Delivery is asynchronous (Celery sweeper with retries).

Implementation (outputs module): unknown, disabled and too-quiet channels are skipped; the insert is
``ON CONFLICT (alert_id, channel_id) DO NOTHING`` so a repeated call never duplicates a row (the returned list
holds only the rows created by this call). ``app.outputs.tasks`` sweeps pending rows every 30 seconds.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.risk import severity_rank
from app.models import Alert, AlertRule, Notification, NotificationChannel


async def enqueue_for_alert(session: AsyncSession, alert: Alert, rule: AlertRule | None) -> list[Notification]:
    if rule is None or not rule.channel_ids:
        return []
    wanted = list(dict.fromkeys(rule.channel_ids))
    channels = (
        await session.execute(
            select(NotificationChannel).where(NotificationChannel.id.in_(wanted), NotificationChannel.enabled.is_(True))
        )
    ).scalars()
    rank = severity_rank(alert.severity)
    eligible = {c.id for c in channels if severity_rank(c.min_severity) <= rank}
    channel_ids = [cid for cid in wanted if cid in eligible]
    if not channel_ids:
        return []
    stmt = (
        insert(Notification)
        .values([{"alert_id": alert.id, "channel_id": cid, "status": "pending", "attempts": 0} for cid in channel_ids])
        .on_conflict_do_nothing(index_elements=[Notification.alert_id, Notification.channel_id])
        .returning(Notification)
    )
    return list((await session.scalars(stmt)).all())
