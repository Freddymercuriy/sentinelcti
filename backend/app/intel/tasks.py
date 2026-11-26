"""Celery tasks of the intel module (auto-discovered by ``app.workers.celery_app``; thin wrappers, test the async
functions).

* ``sentinel.maintenance.ioc_decay`` (nightly 03:30 UTC): confidence decay, ``active`` -> ``expired`` past
  ``expires_at``, release of IOCs whose allowlist entries lapsed (``app.intel.decay.run_decay``).
* ``sentinel.feeds.ioc_reindex`` (weekly, Sunday 04:30 UTC): full OpenSearch rebuild, which also drops documents of
  IOCs purged by retention; a no-op while OpenSearch is disabled.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from celery.schedules import crontab

from app.intel.decay import DecayCounts, run_decay
from app.intel.opensearch import OpenSearchClient, ReindexResult, reindex_all
from app.workers.runtime import run_async

# Defined before the Celery app is imported: ``app.workers.celery_app`` collects every module's BEAT_SCHEDULE while
# importing the task modules, and when this module triggers that import it is still only partially initialized.
BEAT_SCHEDULE: dict[str, dict[str, Any]] = {
    "ioc-decay": {"task": "sentinel.maintenance.ioc_decay", "schedule": crontab(hour=3, minute=30)},
    "ioc-reindex": {
        "task": "sentinel.feeds.ioc_reindex",
        "schedule": crontab(hour=4, minute=30, day_of_week="sun"),
    },
}

from app.workers.celery_app import celery_app  # noqa: E402

__all__ = ["BEAT_SCHEDULE", "DecayCounts", "ReindexResult", "ioc_decay", "ioc_reindex", "reindex_index", "run_decay"]


async def reindex_index() -> ReindexResult:
    client = OpenSearchClient.from_settings()
    if client is None:
        return ReindexResult(status="disabled")
    from app.db import get_sessionmaker

    async with get_sessionmaker()() as session, client:
        return await reindex_all(session, client)


@celery_app.task(name="sentinel.maintenance.ioc_decay", ignore_result=True)
def ioc_decay() -> dict[str, int]:
    return run_async(run_decay()).as_dict()


@celery_app.task(name="sentinel.feeds.ioc_reindex", ignore_result=True)
def ioc_reindex() -> dict[str, Any]:
    return asdict(run_async(reindex_index()))
