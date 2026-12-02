"""Domain events via a transactional outbox + realtime fan-out.

Producers call ``emit()`` inside the same transaction as the data change. ``dispatch_pending()`` (a
Celery task every few seconds) locks pending rows with ``FOR UPDATE SKIP LOCKED`` and runs matching
handlers, each inside a SAVEPOINT. Handlers MUST be idempotent: delivery is at-least-once, and when one
handler fails the event is retried for all handlers.

Event catalogue (payloads are JSON objects; see docs/API.md for fields):
  ioc.created, ioc.asset_match, vuln.created, vuln.kev_added, vuln.asset_match,
  exposure.detected, feed.failed, feed.run_finished, alert.created, alert.updated,
  regional.item_created, regional.asset_match, regional.item_published
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import EventOutbox, utcnow

logger = logging.getLogger(__name__)

Handler = Callable[[AsyncSession, EventOutbox], Awaitable[None]]
BACKOFF_SECONDS = (5, 30, 120, 600, 1800, 3600, 7200)
REALTIME_CHANNEL = "sentinel:events"


class HandlerRegistry:
    def __init__(self) -> None:
        self._handlers: list[tuple[str, Handler]] = []

    def on(self, pattern: str) -> Callable[[Handler], Handler]:
        def decorator(fn: Handler) -> Handler:
            self._handlers.append((pattern, fn))
            return fn

        return decorator

    def add(self, pattern: str, fn: Handler) -> None:
        self._handlers.append((pattern, fn))

    def matching(self, event_type: str) -> list[Handler]:
        return [fn for pattern, fn in self._handlers if fnmatch.fnmatchcase(event_type, pattern)]


_default_registry = HandlerRegistry()
on = _default_registry.on
_handlers_loaded = False


def default_registry() -> HandlerRegistry:
    return _default_registry


def load_handlers() -> None:
    """Import every ``app/<pkg>/handlers.py`` so their ``@on(...)`` registrations run (once)."""
    global _handlers_loaded
    if _handlers_loaded:
        return
    from app.core.discovery import import_app_modules

    import_app_modules("handlers")
    _handlers_loaded = True


def to_jsonable(payload: Any) -> Any:
    def default(o: Any) -> Any:
        if isinstance(o, (dt.datetime, dt.date)):
            return o.isoformat()
        return str(o)

    return json.loads(json.dumps(payload, default=default))


async def emit(
    session: AsyncSession, event_type: str, *, entity_type: str, entity_id: Any, payload: dict[str, Any]
) -> EventOutbox:
    event = EventOutbox(
        event_type=event_type, entity_type=entity_type, entity_id=str(entity_id), payload=to_jsonable(payload)
    )
    session.add(event)
    return event


async def dispatch_pending(
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    *,
    registry: HandlerRegistry | None = None,
    batch_size: int = 100,
    max_attempts: int = 8,
) -> int:
    """Process one batch of due events; returns the number of events taken."""
    if registry is None:
        load_handlers()
        registry = _default_registry
    if sessionmaker is None:
        from app.db import get_sessionmaker

        sessionmaker = get_sessionmaker()

    taken = 0
    async with sessionmaker() as session, session.begin():
        events = (
            (
                await session.execute(
                    select(EventOutbox)
                    .where(EventOutbox.status == "pending", EventOutbox.available_at <= func.now())
                    .order_by(EventOutbox.id)
                    .limit(batch_size)
                    .with_for_update(skip_locked=True)
                )
            )
            .scalars()
            .all()
        )
        for event in events:
            taken += 1
            error: str | None = None
            for handler in registry.matching(event.event_type):
                try:
                    async with session.begin_nested():
                        await handler(session, event)
                except Exception as exc:  # handler isolation: record and retry later
                    name = getattr(handler, "__qualname__", "handler")
                    error = f"{name}: {type(exc).__name__}: {exc}"[:1000]
                    logger.warning("event handler failed", extra={"event_id": event.id, "handler": name}, exc_info=True)
            now = utcnow()
            if error is None:
                event.status, event.processed_at = "done", now
            else:
                event.attempts += 1
                event.last_error = error
                if event.attempts >= max_attempts:
                    event.status = "parked"
                else:
                    delay = BACKOFF_SECONDS[min(event.attempts - 1, len(BACKOFF_SECONDS) - 1)]
                    event.available_at = now + dt.timedelta(seconds=delay)
    return taken


async def publish_realtime(event_type: str, data: dict[str, Any]) -> None:
    """Best-effort push to dashboards (SSE). Never raises."""
    try:
        from app.core.redis import get_redis

        await get_redis().publish(REALTIME_CHANNEL, json.dumps({"type": event_type, "data": to_jsonable(data)}))
    except Exception:
        logger.warning("realtime publish failed", exc_info=True)
