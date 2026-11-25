import pytest
from sqlalchemy import select

from app.core import audit, events
from app.models import AuditLog, EventOutbox


def test_celery_app_routes_and_merges_module_beat_schedules():
    from app.workers.celery_app import QUEUES, celery_app

    schedule = celery_app.conf.beat_schedule
    assert schedule["events-dispatch"]["task"] == "sentinel.events.dispatch"
    assert "retention-purge" in schedule and "audit-anchor" in schedule
    assert set(QUEUES) >= {"feeds", "alerts", "notify", "reports", "maintenance"}
    assert celery_app.conf.task_acks_late is True
    assert celery_app.conf.task_serializer == "json"
    assert celery_app.amqp.router.route({}, "sentinel.feeds.pull")["queue"].name == "feeds"
    assert celery_app.amqp.router.route({}, "sentinel.notify.deliver")["queue"].name == "notify"


def test_run_async_reuses_one_event_loop():
    import asyncio

    from app.workers.runtime import run_async

    async def current_loop():
        return asyncio.get_running_loop()

    assert run_async(current_loop()) is run_async(current_loop())


async def test_dispatch_all_drains_the_outbox(session, monkeypatch):
    from app.workers import tasks

    registry = events.HandlerRegistry()
    handled = []

    @registry.on("*")
    async def handler(s, ev):
        handled.append(ev.entity_id)

    monkeypatch.setattr(events, "_default_registry", registry)
    monkeypatch.setattr(events, "_handlers_loaded", True)
    for i in range(130):
        await events.emit(session, "ioc.created", entity_type="ioc", entity_id=str(i), payload={})
    await session.commit()
    assert await tasks.dispatch_all() == 130
    assert len(handled) == 130
    pending = (await session.execute(select(EventOutbox).where(EventOutbox.status == "pending"))).scalars().all()
    assert pending == []


async def test_retention_job_records_counts_in_audit_log(session):
    from app.workers import tasks

    counts = await tasks.purge_and_audit()
    assert "iocs_expired" in counts
    entry = (await session.execute(select(AuditLog).where(AuditLog.action == "retention.purge"))).scalar_one()
    assert entry.details["iocs_expired"] == 0


async def test_audit_anchor_writes_head_hash_to_report_store(session, tmp_path, settings_env):
    import json

    from app.workers import tasks

    settings_env(report_storage_dir=str(tmp_path))
    await audit.record(session, action="x", actor_type="system")
    await session.commit()
    anchor = await tasks.write_audit_anchor()
    assert anchor["verified"] is True and anchor["head_id"] == 1
    files = list((tmp_path / "audit-anchors").glob("*.jsonl"))
    assert len(files) == 1
    line = json.loads(files[0].read_text().strip().splitlines()[-1])
    assert line["head_hash"] == anchor["head_hash"]


@pytest.mark.parametrize("module", ["app.workers.tasks"])
def test_task_modules_import(module):
    __import__(module)
