"""Celery tasks of Module 8 (``sentinel.regional.*`` runs on the ``regional`` queue).

* ``sentinel.regional.pull(key, trigger, triggered_by)``: one run of a regional source through the shared feed
  runner (``app.feeds.runner.run_feed``: source lock, lawful basis, processing record, sanitized errors), then the
  new items of that run go to ``sentinel.regional.process`` in chunks of ``PROCESS_CHUNK``. The feed scheduler
  (``app.feeds.tasks``) and the manual run endpoints send regional sources here, except onion sources: this task
  refuses them (``refused``) without running anything.
* ``sentinel.darkweb.pull(key, trigger, triggered_by)`` (stage 6, queue ``darkweb``, consumed only by the darkweb
  worker): the same for onion sources, and only for them (anything else is ``refused``). It clears the "already
  queued" marker of ``app.feeds.tasks.enqueue_darkweb_pull`` first; its items go to ``sentinel.regional.process`` on
  the regional queue like any other (the LLM gate keeps onion content from every model).
* ``sentinel.regional.process(item_ids)``: the pipeline (``app.regional.pipeline.process``); idempotent.
* ``sentinel.regional.process_pending`` every 5 minutes: items still ``new`` 10 minutes after they were stored
  (a lost task, a worker restart or an earlier failure) are processed again.
* ``sentinel.regional.publish_due`` every minute: publication policy, planning and sending
  (``app.regional.publish.sender``). Sends nothing while ``regional_settings.publishing.enabled`` is false.
* ``sentinel.regional.digest`` every minute: the daily digest once the configured local time has passed
  (``app.regional.publish.digest``; idempotent per date).
* ``sentinel.regional.media_tick`` every 15 minutes and the ``sentinel.media.*`` tasks of image analysis (stage 5,
  ``app.regional.media.tasks``; ``sentinel.media.*`` runs on the ``media`` queue of the media worker only).
* ``sentinel.regional.refresh_ip_country``: reload ``ip_country_ranges`` from the RIPE NCC delegated-extended file.
  Deliberately NOT scheduled: it only runs when started by hand and ``SENTINEL_REGIONAL_IPCOUNTRY_ENABLED`` is true
  (the owner clears a legal question on the file's terms of use first).
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any

# Defined before the Celery app is imported (see app/intel/tasks.py): celery_app collects BEAT_SCHEDULE on import.
BEAT_SCHEDULE: dict[str, dict[str, Any]] = {
    "regional-process-pending": {"task": "sentinel.regional.process_pending", "schedule": 300.0},
    # publishing (stage 3): both do nothing until regional_settings.publishing.enabled is true
    "regional-publish-due": {"task": "sentinel.regional.publish_due", "schedule": 60.0},
    "regional-digest": {"task": "sentinel.regional.digest", "schedule": 60.0},
    # image analysis (stage 5): queues sentinel.media.purge only while media analysis is on or files are left
    "regional-media-tick": {"task": "sentinel.regional.media_tick", "schedule": 900.0},
}

from sqlalchemy import select  # noqa: E402

from app.core.redis import get_redis  # noqa: E402
from app.db import get_sessionmaker  # noqa: E402
from app.feeds.runner import RunOutcome, run_feed  # noqa: E402
from app.models import FeedSource, utcnow  # noqa: E402
from app.regional import ipcountry  # noqa: E402
from app.regional.darkweb import DARKWEB_CONNECTORS, PENDING_PREFIX  # noqa: E402
from app.regional.media import tasks as media_tasks  # noqa: E402, F401 - registers sentinel.media.* (stage 5)
from app.regional.pipeline.process import pending_item_ids, process_items, run_item_ids  # noqa: E402
from app.regional.publish import digest as publish_digest  # noqa: E402
from app.regional.publish import sender as publish_sender  # noqa: E402
from app.workers.celery_app import celery_app  # noqa: E402
from app.workers.runtime import run_async  # noqa: E402

logger = logging.getLogger(__name__)

PROCESS_CHUNK = 20
PENDING_AGE = dt.timedelta(minutes=10)
PENDING_LIMIT = 200


def enqueue_process(item_ids: list[uuid.UUID]) -> int:
    """Send ``item_ids`` to ``sentinel.regional.process`` in chunks (seam for tests); returns the chunk count."""
    chunks = [item_ids[i : i + PROCESS_CHUNK] for i in range(0, len(item_ids), PROCESS_CHUNK)]
    for chunk in chunks:
        process.delay([str(i) for i in chunk])
    return len(chunks)


async def _connector_of(key: str) -> str | None:
    async with get_sessionmaker()() as session:
        return await session.scalar(select(FeedSource.connector).where(FeedSource.key == key))


def _refused(key: str, reason: str) -> dict[str, Any]:
    logger.warning("feed pull refused on this queue", extra={"source_key": key, "reason": reason})
    return RunOutcome(key, "refused", error=reason).as_dict()


async def pull_source(key: str, trigger: str = "schedule", triggered_by: uuid.UUID | None = None) -> dict[str, Any]:
    """A regional source run on the regional queue; onion sources are refused here (they need the darkweb worker)."""
    if await _connector_of(key) in DARKWEB_CONNECTORS:
        return _refused(key, "onion sources run on the darkweb worker only")
    return await _pull(key, trigger, triggered_by)


async def pull_onion_source(
    key: str, trigger: str = "schedule", triggered_by: uuid.UUID | None = None
) -> dict[str, Any]:
    """An onion source run on the darkweb worker; any other connector is refused here."""
    await get_redis().delete(PENDING_PREFIX + key)
    if await _connector_of(key) not in DARKWEB_CONNECTORS:
        return _refused(key, "only onion sources run on the darkweb worker")
    return await _pull(key, trigger, triggered_by)


async def _pull(key: str, trigger: str, triggered_by: uuid.UUID | None) -> dict[str, Any]:
    outcome = await run_feed(key, trigger=trigger, triggered_by=triggered_by)
    result = outcome.as_dict()
    if outcome.run_id is not None:
        async with get_sessionmaker()() as session:
            ids = await run_item_ids(session, outcome.run_id)
        result["process_chunks"] = enqueue_process(ids) if ids else 0
    return result


async def enqueue_pending(now: dt.datetime | None = None) -> int:
    async with get_sessionmaker()() as session:
        ids = await pending_item_ids(session, older_than=(now or utcnow()) - PENDING_AGE, limit=PENDING_LIMIT)
    return enqueue_process(ids) if ids else 0


async def refresh_ip_country_ranges() -> int:
    async with get_sessionmaker()() as session:
        count = await ipcountry.refresh(session)
        await session.commit()
    return count


@celery_app.task(name="sentinel.regional.pull", ignore_result=True)
def pull(key: str, trigger: str = "schedule", triggered_by: str | None = None) -> dict[str, Any]:
    return run_async(pull_source(key, trigger, uuid.UUID(triggered_by) if triggered_by else None))


@celery_app.task(name="sentinel.darkweb.pull", ignore_result=True)
def darkweb_pull(key: str, trigger: str = "schedule", triggered_by: str | None = None) -> dict[str, Any]:
    return run_async(pull_onion_source(key, trigger, uuid.UUID(triggered_by) if triggered_by else None))


@celery_app.task(name="sentinel.regional.process", ignore_result=True)
def process(item_ids: list[str]) -> dict[str, int]:
    return run_async(process_items(item_ids))


@celery_app.task(name="sentinel.regional.process_pending", ignore_result=True)
def process_pending() -> int:
    return run_async(enqueue_pending())


@celery_app.task(name="sentinel.regional.refresh_ip_country", ignore_result=True)
def refresh_ip_country() -> int:
    return run_async(refresh_ip_country_ranges())


@celery_app.task(name="sentinel.regional.publish_due", ignore_result=True)
def publish_due() -> dict[str, Any]:
    return run_async(publish_sender.publish_due())


@celery_app.task(name="sentinel.regional.digest", ignore_result=True)
def digest() -> dict[str, Any]:
    return run_async(publish_digest.run_digest())
