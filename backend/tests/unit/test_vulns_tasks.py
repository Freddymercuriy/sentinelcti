"""Celery wrappers of app.vulns: KEV backfill, daily re-match (and the weekly ATT&CK sync)."""

import uuid

from celery.schedules import crontab

from app.feeds.runner import RunOutcome
from app.vulns import tasks
from app.vulns.attack import SyncResult
from app.workers import celery_app as celery_module
from app.workers.celery_app import celery_app


def test_vuln_tasks_are_registered_scheduled_and_routed_to_the_feeds_queue():
    names = {"sentinel.feeds.nvd_backfill_kev", "sentinel.feeds.vuln_rematch", "sentinel.feeds.attack_sync"}
    assert names <= set(celery_app.tasks)
    assert {celery_app.amqp.router.route({}, name)["queue"].name for name in names} == {"feeds"}
    scheduled = {entry["task"]: entry["schedule"] for entry in tasks.BEAT_SCHEDULE.values()}
    assert scheduled["sentinel.feeds.nvd_backfill_kev"] == 900.0
    assert scheduled["sentinel.feeds.vuln_rematch"] == crontab(hour=3, minute=30)
    assert scheduled["sentinel.feeds.attack_sync"] == crontab(day_of_week="sun", hour=4, minute=15)
    # what the worker merges at start-up (celery_app is imported first there)
    assert set(tasks.BEAT_SCHEDULE) <= set(celery_module._load_task_modules())


def test_backfill_task_returns_a_json_friendly_outcome(monkeypatch):
    run_id = uuid.uuid4()

    async def backfilled():
        return RunOutcome("nvd", "success", run_id=run_id, fetched=2, updated=2)

    async def nothing_to_do():
        return None

    monkeypatch.setattr(tasks, "backfill_kev", backfilled)
    result = tasks.nvd_backfill_kev.run()
    assert (result["status"], result["run_id"], result["updated"]) == ("success", str(run_id), 2)
    monkeypatch.setattr(tasks, "backfill_kev", nothing_to_do)
    assert tasks.nvd_backfill_kev.run() is None


def test_rematch_task_reports_the_new_matches(monkeypatch):
    async def rematched():
        return 4

    monkeypatch.setattr(tasks, "rematch_recent", rematched)
    assert tasks.vuln_rematch.run() == {"new_matches": 4}


def test_attack_sync_task_reports_the_catalogue_counts(monkeypatch):
    async def synced():
        return SyncResult(fetched=867, created=2, updated=5, rejected=0)

    monkeypatch.setattr(tasks, "sync_attack", synced)
    assert tasks.attack_sync.run() == {"fetched": 867, "created": 2, "updated": 5, "rejected": 0}
