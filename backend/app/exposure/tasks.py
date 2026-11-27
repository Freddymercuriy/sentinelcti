"""Celery tasks of the exposure module (auto-discovered; thin wrappers around the async jobs below).

* ``sentinel.exposure.sync_breaches`` (daily 04:10 UTC): mirror the public HIBP catalogue into ``breaches``.
* ``sentinel.exposure.check_domains`` (daily 04:40 UTC, after the catalogue sync): HIBP domain search for every
  verified, monitored domain, one system-basis processing record per asset (``service.check_all_domains``).
* ``sentinel.exposure.check_domain(asset_id, record_id)``: one on-demand check under the processing record opened by
  ``POST /exposures/check``; enqueued through ``enqueue_check`` (the seam tests monkeypatch).
* ``sentinel.exposure.expire_accepted_risk`` (daily 00:20 UTC): lapsed ``accepted_risk`` -> ``triaged`` (system).
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any

from celery.schedules import crontab
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.exposure import catalog, hibp, service, workflow
from app.workers.runtime import run_async

logger = logging.getLogger(__name__)

# Defined before the Celery app is imported (see app.intel.tasks): the app collects BEAT_SCHEDULE while importing.
BEAT_SCHEDULE: dict[str, dict[str, Any]] = {
    "exposure-sync-breaches": {"task": "sentinel.exposure.sync_breaches", "schedule": crontab(hour=4, minute=10)},
    "exposure-check-domains": {"task": "sentinel.exposure.check_domains", "schedule": crontab(hour=4, minute=40)},
    "exposure-expire-accepted-risk": {
        "task": "sentinel.exposure.expire_accepted_risk",
        "schedule": crontab(hour=0, minute=20),
    },
}

from app.workers.celery_app import celery_app  # noqa: E402

Sessionmaker = async_sessionmaker[AsyncSession]


def _sessionmaker(sessionmaker: Sessionmaker | None) -> Sessionmaker:
    if sessionmaker is not None:
        return sessionmaker
    from app.db import get_sessionmaker

    return get_sessionmaker()


async def run_sync_breaches(*, sessionmaker: Sessionmaker | None = None) -> dict[str, Any]:
    async with _sessionmaker(sessionmaker)() as session:
        try:
            counts = await catalog.sync_breaches(session)
        except hibp.HibpError as exc:
            logger.warning("hibp catalogue sync failed", extra={"code": exc.code, "status_code": exc.status_code})
            return {"error": exc.code}
        await session.commit()
    return dict(counts)


async def run_check_domains(*, sessionmaker: Sessionmaker | None = None) -> dict[str, int]:
    async with _sessionmaker(sessionmaker)() as session:
        return await service.check_all_domains(session)


async def run_check_domain(
    asset_id: str, record_id: str, *, sessionmaker: Sessionmaker | None = None
) -> dict[str, Any]:
    async with _sessionmaker(sessionmaker)() as session:
        result = await service.run_check(session, uuid.UUID(asset_id), uuid.UUID(record_id))
    if result is None:
        return {"outcome": "not_run"}
    return {"outcome": result.outcome, **result.summary}


async def run_expire_accepted_risk(*, sessionmaker: Sessionmaker | None = None, now: dt.datetime | None = None) -> int:
    async with _sessionmaker(sessionmaker)() as session:
        moved = await workflow.expire_accepted_risk(session, now=now)
        await session.commit()
    return moved


@celery_app.task(name="sentinel.exposure.sync_breaches", ignore_result=True)
def sync_breaches() -> dict[str, Any]:
    return run_async(run_sync_breaches())


@celery_app.task(name="sentinel.exposure.check_domains", ignore_result=True)
def check_domains() -> dict[str, int]:
    return run_async(run_check_domains())


@celery_app.task(name="sentinel.exposure.check_domain", ignore_result=True)
def check_domain(asset_id: str, record_id: str) -> dict[str, Any]:
    return run_async(run_check_domain(asset_id, record_id))


@celery_app.task(name="sentinel.exposure.expire_accepted_risk", ignore_result=True)
def expire_accepted_risk() -> dict[str, int]:
    return {"moved": run_async(run_expire_accepted_risk())}


def enqueue_check(asset_id: uuid.UUID, record_id: uuid.UUID) -> None:
    """Seam for ``POST /exposures/check`` (tests monkeypatch it; the test broker is unreachable)."""
    check_domain.delay(str(asset_id), str(record_id))
