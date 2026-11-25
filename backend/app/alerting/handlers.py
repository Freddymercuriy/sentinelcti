"""Outbox handlers for Module 7: every alert-producing event type goes through the rule engine.

Registered for each of ``ALERT_EVENT_TYPES`` (exact patterns, so other ``vuln.*``/``ioc.*`` events such
as ``ioc.updated`` never reach the engine). Runs inside the dispatcher's transaction and SAVEPOINT: no
commits here; the engine is idempotent under redelivery.
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting import engine
from app.core.events import on
from app.models import EventOutbox
from app.models.alerting import ALERT_EVENT_TYPES


async def handle_alert_event(session: AsyncSession, event: EventOutbox) -> None:
    await engine.process_event(session, event)


for _event_type in ALERT_EVENT_TYPES:
    on(_event_type)(handle_alert_event)
