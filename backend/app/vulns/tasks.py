"""Celery tasks of app.vulns (auto-discovered; ``sentinel.feeds.*`` runs on the ``feeds`` queue).

* ``sentinel.feeds.nvd_backfill_kev`` every 15 min: up to 50 unscored KEV CVEs from NVD (``app.vulns.backfill``).
* ``sentinel.feeds.vuln_rematch`` daily: KEV + recently modified CVEs against today's software inventory.
"""

from __future__ import annotations

from typing import Any

from celery.schedules import crontab

from app.vulns.backfill import backfill_kev
from app.vulns.matching import rematch_recent
from app.workers.celery_app import celery_app
from app.workers.runtime import run_async

BEAT_SCHEDULE: dict[str, Any] = {
    "feeds-nvd-backfill-kev": {"task": "sentinel.feeds.nvd_backfill_kev", "schedule": 900.0},
    "feeds-vuln-rematch": {"task": "sentinel.feeds.vuln_rematch", "schedule": crontab(hour=3, minute=30)},
}


@celery_app.task(name="sentinel.feeds.nvd_backfill_kev", ignore_result=True)
def nvd_backfill_kev() -> dict[str, Any] | None:
    outcome = run_async(backfill_kev())
    return outcome.as_dict() if outcome is not None else None


@celery_app.task(name="sentinel.feeds.vuln_rematch", ignore_result=True)
def vuln_rematch() -> dict[str, int]:
    return {"new_matches": run_async(rematch_recent())}
