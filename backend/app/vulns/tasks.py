"""Celery tasks of app.vulns (auto-discovered; ``sentinel.feeds.*`` runs on the ``feeds`` queue).

* ``sentinel.feeds.nvd_backfill_kev`` every 15 min: up to 50 unscored KEV CVEs from NVD (``app.vulns.backfill``).
* ``sentinel.feeds.vuln_rematch`` daily: KEV + recently modified CVEs against today's software inventory.
* ``sentinel.feeds.attack_sync`` weekly: the MITRE ATT&CK Enterprise catalogue (``app.vulns.attack``).
* ``sentinel.feeds.nvd_lookup_cves`` on demand: unknown CVE ids named in regional reports (``app.regional``).
"""

from __future__ import annotations

from typing import Any

from celery.schedules import crontab

from app.vulns.attack import sync_attack
from app.vulns.backfill import backfill_kev, lookup_cves
from app.vulns.matching import rematch_recent
from app.workers.celery_app import celery_app
from app.workers.runtime import run_async

BEAT_SCHEDULE: dict[str, Any] = {
    "feeds-nvd-backfill-kev": {"task": "sentinel.feeds.nvd_backfill_kev", "schedule": 900.0},
    "feeds-vuln-rematch": {"task": "sentinel.feeds.vuln_rematch", "schedule": crontab(hour=3, minute=30)},
    "feeds-attack-sync": {
        "task": "sentinel.feeds.attack_sync",
        "schedule": crontab(day_of_week="sun", hour=4, minute=15),
    },
}


@celery_app.task(name="sentinel.feeds.nvd_backfill_kev", ignore_result=True)
def nvd_backfill_kev() -> dict[str, Any] | None:
    outcome = run_async(backfill_kev())
    return outcome.as_dict() if outcome is not None else None


@celery_app.task(name="sentinel.feeds.vuln_rematch", ignore_result=True)
def vuln_rematch() -> dict[str, int]:
    return {"new_matches": run_async(rematch_recent())}


@celery_app.task(name="sentinel.feeds.attack_sync", ignore_result=True)
def attack_sync() -> dict[str, int]:
    return run_async(sync_attack()).as_dict()


@celery_app.task(name="sentinel.feeds.nvd_lookup_cves", ignore_result=True)
def nvd_lookup_cves(cve_ids: list[str]) -> dict[str, Any] | None:
    outcome = run_async(lookup_cves(list(cve_ids)))
    return outcome.as_dict() if outcome is not None else None
