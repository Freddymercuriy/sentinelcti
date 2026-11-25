"""Realtime pushes (Redis pub/sub -> SSE) that happen only AFTER the surrounding transaction commits.

Why: alert handlers run inside the outbox dispatcher's transaction and a per-handler SAVEPOINT, and API
routes commit explicitly. Publishing earlier would announce alerts that can still roll back.

How (``publish_after_commit``):
* Messages are queued on ``session.sync_session.info`` together with the ``SessionTransaction`` that was
  innermost when they were queued (the handler's SAVEPOINT, or the root transaction).
* ``after_soft_rollback(previous_transaction)`` drops every message queued inside the rolled-back
  transaction or one of its descendants, so a failed handler (SAVEPOINT rollback) never publishes while its
  siblings still do.
* ``after_commit`` is also fired by SQLAlchemy when a SAVEPOINT is *released*, so the listener only
  publishes when no nested transaction is active, i.e. on the root COMMIT.
* Publishing awaits ``app.core.events.publish_realtime`` through SQLAlchemy's greenlet bridge
  (``await_``): it completes before ``await session.commit()`` returns, also in Celery workers whose event
  loop stops between tasks. Outside a greenlet it falls back to a background task (see ``drain``).
  ``publish_realtime`` never raises and the push is bounded by ``PUBLISH_TIMEOUT_SECONDS``.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, SessionTransaction
from sqlalchemy.util.concurrency import in_greenlet

from app.core import events

try:  # SQLAlchemy >= 2.1
    from sqlalchemy.util.concurrency import await_ as _await
except ImportError:  # pragma: no cover - SQLAlchemy 2.0
    from sqlalchemy.util import await_only as _await

logger = logging.getLogger(__name__)

PUBLISH_TIMEOUT_SECONDS = 2.0
_QUEUE_KEY = "sentinel.alerting.realtime_queue"
_background: set[asyncio.Task[None]] = set()

Queued = tuple[SessionTransaction | None, str, dict[str, Any]]


def publish_after_commit(session: AsyncSession | Session, event_type: str, data: dict[str, Any]) -> None:
    """Queue ``{type, data}`` for the realtime channel; it is sent once the root transaction commits."""
    sync = session.sync_session if isinstance(session, AsyncSession) else session
    queue: list[Queued] | None = sync.info.get(_QUEUE_KEY)
    if queue is None:
        queue = []
        sync.info[_QUEUE_KEY] = queue
        event.listen(sync, "after_commit", _after_commit)
        event.listen(sync, "after_soft_rollback", _after_soft_rollback)
    transaction = sync.get_nested_transaction() or sync.get_transaction()
    queue.append((transaction, event_type, data))


def _within(transaction: SessionTransaction | None, ended: SessionTransaction) -> bool:
    if transaction is None:  # queued before the transaction auto-began: belongs to the next root
        return ended.parent is None
    current: SessionTransaction | None = transaction
    while current is not None:
        if current is ended:
            return True
        current = current.parent
    return False


def _after_soft_rollback(session: Session, previous_transaction: SessionTransaction) -> None:
    queue: list[Queued] | None = session.info.get(_QUEUE_KEY)
    if queue:
        queue[:] = [item for item in queue if not _within(item[0], previous_transaction)]


def _after_commit(session: Session) -> None:
    if session.in_nested_transaction():
        return  # a SAVEPOINT was released; the root transaction can still roll back
    queue: list[Queued] | None = session.info.get(_QUEUE_KEY)
    if not queue:
        return
    messages = [(event_type, data) for _, event_type, data in queue]
    queue.clear()
    _deliver(messages)


async def _publish_all(messages: list[tuple[str, dict[str, Any]]]) -> None:
    try:
        async with asyncio.timeout(PUBLISH_TIMEOUT_SECONDS):
            for event_type, data in messages:
                await events.publish_realtime(event_type, data)
    except TimeoutError:
        logger.warning("realtime publish timed out", extra={"messages": len(messages)})


def _deliver(messages: list[tuple[str, dict[str, Any]]]) -> None:
    if in_greenlet():
        _await(_publish_all(messages))
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        logger.warning("realtime publish skipped: no running event loop", extra={"messages": len(messages)})
        return
    task = loop.create_task(_publish_all(messages))
    _background.add(task)
    task.add_done_callback(_background.discard)


async def drain() -> None:
    """Wait for fallback background publishes (tests, graceful shutdown)."""
    while _background:
        await asyncio.gather(*list(_background), return_exceptions=True)
