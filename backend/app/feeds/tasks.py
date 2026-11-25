"""Feed scheduling: beat ticks every minute and enqueues a pull for every source that is due.

A source is due when it is enabled, has its API key (if it needs one), has no run in progress and
``last_run_at + interval_seconds <= now`` (or it never ran). The per-source lock in the runner still
guarantees that two pulls of the same source never overlap.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any

from sqlalchemy import select

from app.db import get_sessionmaker
from app.feeds.runner import run_feed
from app.feeds.status import configured_integrations, is_due
from app.models import FeedRun, FeedSource, utcnow
from app.workers.celery_app import celery_app
from app.workers.runtime import run_async

logger = logging.getLogger(__name__)

BEAT_SCHEDULE: dict[str, Any] = {
    "feeds-schedule": {"task": "sentinel.feeds.schedule", "schedule": 60.0},
}
# A run "running" for longer than this belongs to a dead worker (Celery hard limit is 30 min).
RUNNING_GRACE = dt.timedelta(hours=2)


async def due_sources(now: dt.datetime) -> list[str]:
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
        due.append(source.key)
    return sorted(due)


async def schedule_due(now: dt.datetime | None = None) -> list[str]:
    due = await due_sources(now or utcnow())
    for key in due:
        enqueue_pull(key)
    if due:
        logger.info("feed pulls enqueued", extra={"sources": due})
    return due


def enqueue_pull(key: str, trigger: str = "schedule", triggered_by: uuid.UUID | None = None) -> None:
    """Seam for request handlers and the scheduler (tests monkeypatch it; the test broker is unreachable)."""
    pull.delay(key, trigger, str(triggered_by) if triggered_by else None)


@celery_app.task(name="sentinel.feeds.schedule", ignore_result=True)
def schedule() -> list[str]:
    return run_async(schedule_due())


@celery_app.task(name="sentinel.feeds.pull", ignore_result=True)
def pull(key: str, trigger: str = "schedule", triggered_by: str | None = None) -> dict[str, Any]:
    outcome = run_async(run_feed(key, trigger=trigger, triggered_by=uuid.UUID(triggered_by) if triggered_by else None))
    return outcome.as_dict()
