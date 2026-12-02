"""Feed scheduling: beat ticks every minute and enqueues a pull for every source that is due.

A source is due when it is enabled, has its API key (if it needs one), has no run in progress and
``last_run_at + interval_seconds <= now`` (or it never ran). The per-source lock in the runner still
guarantees that two pulls of the same source never overlap. Module 8 (``module='regional'``) sources go to
``sentinel.regional.pull`` on the ``regional`` queue (same runner, then the regional pipeline), except onion sources:
they go only to ``sentinel.darkweb.pull`` on the ``darkweb`` queue, which only the darkweb worker (Tor, no other
egress) consumes. The others go to ``sentinel.feeds.pull``.

The darkweb worker is opt-in (compose profile ``darkweb``). While it is not running, ``last_run_at`` of an enabled
onion source never moves and the source would be queued again every minute; ``enqueue_darkweb_pull`` therefore keeps
at most one waiting message per source (a Redis ``SET NX`` marker that the task clears when it starts) and lets the
message expire with the marker.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import uuid
from typing import Any

from sqlalchemy import select

from app.core.redis import get_redis
from app.db import get_sessionmaker
from app.feeds.runner import run_feed
from app.feeds.status import configured_integrations, is_due
from app.models import FeedRun, FeedSource, utcnow
from app.regional.darkweb import DARKWEB_CONNECTORS
from app.regional.darkweb import PENDING_PREFIX as DARKWEB_PENDING_PREFIX
from app.workers.celery_app import celery_app
from app.workers.runtime import run_async

logger = logging.getLogger(__name__)

BEAT_SCHEDULE: dict[str, Any] = {
    "feeds-schedule": {"task": "sentinel.feeds.schedule", "schedule": 60.0},
}
# A run "running" for longer than this belongs to a dead worker (Celery hard limit is 30 min).
RUNNING_GRACE = dt.timedelta(hours=2)
MIN_DARKWEB_HOLD_SECONDS = 900


async def due_sources(now: dt.datetime) -> list[str]:
    return [key for key, *_ in await _due(now)]


async def _due(now: dt.datetime) -> list[tuple[str, str, str, int]]:
    """``(key, module, connector, interval_seconds)`` of the due sources, sorted by key."""
    async with get_sessionmaker()() as session:
        sources = list((await session.execute(select(FeedSource).where(FeedSource.enabled.is_(True)))).scalars())
        configured = await configured_integrations(session, (s.integration_name for s in sources))
        busy = set(
            (
                await session.execute(
                    select(FeedRun.source_id).where(
                        FeedRun.status == "running", FeedRun.started_at > now - RUNNING_GRACE
                    )
                )
            ).scalars()
        )
    due = []
    for source in sources:
        if source.requires_key and source.integration_name not in configured:
            continue
        if source.id in busy or not is_due(source, now):
            continue
        due.append((source.key, source.module, source.connector, source.interval_seconds))
    return sorted(due)


async def schedule_due(now: dt.datetime | None = None) -> list[str]:
    due = await _due(now or utcnow())
    for key, module, connector, interval in due:
        if connector in DARKWEB_CONNECTORS:
            await enqueue_darkweb_pull(key, hold_seconds=interval)
        elif module == "regional":
            enqueue_regional_pull(key)
        else:
            enqueue_pull(key)
    keys = [key for key, *_ in due]
    if keys:
        logger.info("feed pulls enqueued", extra={"sources": keys})
    return keys


def enqueue_pull(key: str, trigger: str = "schedule", triggered_by: uuid.UUID | None = None) -> None:
    """Seam for request handlers and the scheduler (tests monkeypatch it; the test broker is unreachable)."""
    pull.delay(key, trigger, str(triggered_by) if triggered_by else None)


def enqueue_regional_pull(key: str, trigger: str = "schedule", triggered_by: uuid.UUID | None = None) -> None:
    """Seam like ``enqueue_pull`` for Module 8 sources (task defined in ``app.regional.tasks``)."""
    celery_app.send_task("sentinel.regional.pull", args=[key, trigger, str(triggered_by) if triggered_by else None])


async def enqueue_darkweb_pull(
    key: str, trigger: str = "schedule", triggered_by: uuid.UUID | None = None, *, hold_seconds: int = 3600
) -> bool:
    """Queue ``sentinel.darkweb.pull`` for an onion source unless one is already waiting; returns whether it sent one.

    The marker and the message live ``hold_seconds`` (the source interval, at least 15 minutes); the task clears the
    marker when it starts (``app.regional.tasks.pull_onion_source``). Seam for request handlers and the scheduler.
    """
    hold = max(MIN_DARKWEB_HOLD_SECONDS, int(hold_seconds))
    redis = get_redis()
    marker = DARKWEB_PENDING_PREFIX + key
    if not await redis.set(marker, "1", nx=True, ex=hold):
        logger.info("darkweb pull already queued", extra={"source_key": key})
        return False
    args = [key, trigger, str(triggered_by) if triggered_by else None]
    try:
        await asyncio.to_thread(celery_app.send_task, "sentinel.darkweb.pull", args=args, expires=hold)
    except Exception:
        await redis.delete(marker)
        raise
    return True


@celery_app.task(name="sentinel.feeds.schedule", ignore_result=True)
def schedule() -> list[str]:
    return run_async(schedule_due())


@celery_app.task(name="sentinel.feeds.pull", ignore_result=True)
def pull(key: str, trigger: str = "schedule", triggered_by: str | None = None) -> dict[str, Any]:
    outcome = run_async(run_feed(key, trigger=trigger, triggered_by=uuid.UUID(triggered_by) if triggered_by else None))
    return outcome.as_dict()
