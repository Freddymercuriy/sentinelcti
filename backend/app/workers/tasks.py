"""Platform tasks: outbox dispatch, retention purge, audit-chain anchoring."""

from __future__ import annotations

import datetime as dt
import json
import logging
from pathlib import Path
from typing import Any

from celery.schedules import crontab

from app.config import get_settings
from app.core import audit, events, privacy
from app.db import get_sessionmaker
from app.workers.celery_app import celery_app
from app.workers.runtime import run_async

logger = logging.getLogger(__name__)

BEAT_SCHEDULE = {
    "events-dispatch": {"task": "sentinel.events.dispatch", "schedule": 5.0},
    "retention-purge": {"task": "sentinel.maintenance.retention_purge", "schedule": crontab(hour=2, minute=15)},
    "audit-anchor": {"task": "sentinel.maintenance.audit_anchor", "schedule": crontab(hour=0, minute=5)},
}


async def dispatch_all(batch_size: int = 100) -> int:
    total = 0
    while True:
        taken = await events.dispatch_pending(batch_size=batch_size)
        total += taken
        if taken < batch_size:
            return total


async def purge_and_audit() -> dict[str, int]:
    async with get_sessionmaker()() as session:
        counts = await privacy.purge_expired(session)
        await audit.record(session, action="retention.purge", actor_type="system", actor_id="scheduler", details=counts)
        await session.commit()
    logger.info("retention purge finished", extra={"counts": counts})
    return counts


async def write_audit_anchor() -> dict[str, Any]:
    """Export the chain head so tampering by a DB superuser is detectable from outside the database."""
    async with get_sessionmaker()() as session:
        result = await audit.verify_chain(session)
        anchor = {
            "ts": dt.datetime.now(dt.UTC).isoformat(),
            "head_id": result.head_id,
            "head_hash": result.head_hash,
            "verified": result.ok,
            "first_broken_id": result.first_broken_id,
        }
        folder = Path(get_settings().report_storage_dir) / "audit-anchors"
        folder.mkdir(parents=True, exist_ok=True)
        with (folder / f"{dt.date.today().isoformat()}.jsonl").open("a") as fh:
            fh.write(json.dumps(anchor) + "\n")
        await audit.record(
            session,
            action="audit.anchor",
            actor_type="system",
            actor_id="scheduler",
            outcome="success" if result.ok else "error",
            details=anchor,
        )
        await session.commit()
    if not result.ok:
        logger.error("audit chain verification FAILED", extra=anchor)
    return anchor


@celery_app.task(name="sentinel.events.dispatch", ignore_result=True)
def dispatch_events() -> int:
    return run_async(dispatch_all())


@celery_app.task(name="sentinel.maintenance.retention_purge", ignore_result=True)
def retention_purge() -> dict[str, int]:
    return run_async(purge_and_audit())


@celery_app.task(name="sentinel.maintenance.audit_anchor", ignore_result=True)
def audit_anchor() -> dict[str, Any]:
    return run_async(write_audit_anchor())


def trigger_dispatch() -> None:
    """Ask a worker to drain the outbox now (best effort; beat runs it every few seconds anyway)."""
    try:
        dispatch_events.delay()
    except Exception:
        logger.warning("could not enqueue outbox dispatch", exc_info=True)
