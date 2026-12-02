"""Celery tasks of image analysis. Imported by ``app.regional.tasks`` (only top-level ``app/<pkg>/tasks.py``
modules are discovered).

``sentinel.media.*`` runs on the ``media`` queue, which only the media worker consumes (compose profile ``media``;
the only service with Tesseract and the quarantine volume):

* ``sentinel.media.intake(item_id)``: fetch an item's image URLs into quarantine (``intake``);
* ``sentinel.media.process(sha256)``: sanitize, OCR, personal-data check and the optional vision step (``process``);
* ``sentinel.media.purge``: strict file deadlines, stale rows, lost tasks and the disk sweep (``purge``).

``sentinel.regional.media_tick`` (every 15 minutes, ``regional`` queue, the ordinary worker) queues
``sentinel.media.purge`` only while media analysis is on or a quarantined file is left, so nothing piles up on the
``media`` queue of a deployment that never runs the media worker; while media analysis is off it also drops image
URLs still waiting on items.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import exists, func, select, update

from app.db import get_sessionmaker
from app.models import RegionalItem, RegionalMedia, utcnow
from app.regional.media import policy
from app.regional.media.intake import intake_item
from app.regional.media.process import process_media
from app.regional.media.purge import purge_media
from app.regional.registry import get_settings_row
from app.workers.celery_app import celery_app
from app.workers.runtime import run_async

TICK_SECONDS = 900.0
PURGE_EXPIRES_SECONDS = 840  # an unconsumed purge message is dropped before the next tick sends another


def enqueue_purge() -> None:
    """Queue ``sentinel.media.purge`` (seam for tests: the test broker is unreachable)."""
    celery_app.send_task("sentinel.media.purge", expires=PURGE_EXPIRES_SECONDS)


async def media_tick(now: dt.datetime | None = None) -> dict[str, int]:
    now = now or utcnow()
    async with get_sessionmaker()() as session:
        enabled = policy.media_enabled(await get_settings_row(session))
        stored = bool(await session.scalar(select(exists().where(RegionalMedia.stored_path.is_not(None)))))
        cleared = 0
        if not enabled:
            result = await session.execute(
                update(RegionalItem).where(func.cardinality(RegionalItem.media_urls) > 0).values(media_urls=[])
            )
            cleared = int(getattr(result, "rowcount", 0) or 0)
        await session.commit()
    if enabled or stored:
        enqueue_purge()
    return {"purge_queued": int(enabled or stored), "urls_dropped_items": cleared}


@celery_app.task(name="sentinel.media.intake", ignore_result=True)
def intake(item_id: str) -> dict[str, int]:
    return run_async(intake_item(item_id))


@celery_app.task(name="sentinel.media.process", ignore_result=True)
def process(sha256: str) -> dict[str, int]:
    return run_async(process_media(sha256))


@celery_app.task(name="sentinel.media.purge", ignore_result=True)
def purge() -> dict[str, int]:
    return run_async(purge_media())


@celery_app.task(name="sentinel.regional.media_tick", ignore_result=True)
def tick() -> dict[str, int]:
    return run_async(media_tick())
