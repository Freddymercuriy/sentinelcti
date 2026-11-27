"""Exposure Celery tasks: schedule/queue wiring, thin wrappers, committed async jobs and the enqueue seam."""

from __future__ import annotations

import datetime as dt

import respx
from sqlalchemy import func, select

from app.core import events
from app.exposure import tasks
from app.models import Breach, Exposure, ProcessingRecord
from tests.helpers.exposure_factories import (
    DOMAIN,
    HIBP,
    hibp_key,
    hibp_record,
    load_fixture,
    monitored_domain,
    seed_catalog,
)
from tests.helpers.factories import make_exposure

TASKS = {
    "sentinel.exposure.check_domains",
    "sentinel.exposure.check_domain",
    "sentinel.exposure.sync_breaches",
    "sentinel.exposure.expire_accepted_risk",
}


async def _quiet(event_type, data):
    return None


def test_beat_schedule_and_queues():
    from app.workers.celery_app import celery_app

    scheduled = {entry["task"] for entry in tasks.BEAT_SCHEDULE.values()}
    assert scheduled == TASKS - {"sentinel.exposure.check_domain"}
    for name, entry in tasks.BEAT_SCHEDULE.items():
        assert celery_app.conf.beat_schedule[name] == entry
        schedule = entry["schedule"]  # daily: one fixed time, every day
        assert (len(schedule.hour), len(schedule.minute), schedule.day_of_week) == (1, 1, set(range(7)))
        assert schedule.day_of_month == set(range(1, 32))
    router = celery_app.amqp.router
    for name in TASKS:
        assert name in celery_app.tasks
        assert router.route({}, name)["queue"].name == "feeds"


def test_task_wrappers_run_the_async_jobs(monkeypatch):
    calls = []

    def fake(name, value):
        async def job(*args, **kwargs):
            calls.append((name, args))
            return value

        return job

    monkeypatch.setattr(tasks, "run_check_domains", fake("domains", {"domains": 0}))
    monkeypatch.setattr(tasks, "run_check_domain", fake("domain", {"outcome": "success"}))
    monkeypatch.setattr(tasks, "run_sync_breaches", fake("sync", {"fetched": 0}))
    monkeypatch.setattr(tasks, "run_expire_accepted_risk", fake("expire", 2))

    assert tasks.check_domains.run() == {"domains": 0}
    assert tasks.check_domain.run("a", "r") == {"outcome": "success"}
    assert tasks.sync_breaches.run() == {"fetched": 0}
    assert tasks.expire_accepted_risk.run() == {"moved": 2}
    assert calls == [("domains", ()), ("domain", ("a", "r")), ("sync", ()), ("expire", ())]


def test_enqueue_check_sends_the_task_with_string_ids(monkeypatch):
    import uuid

    sent = []
    monkeypatch.setattr(tasks.check_domain, "delay", lambda *args: sent.append(args))
    asset_id, record_id = uuid.uuid4(), uuid.uuid4()

    tasks.enqueue_check(asset_id, record_id)

    assert sent == [(str(asset_id), str(record_id))]


async def test_sync_breaches_job_commits_the_catalogue(session, sessionmaker):
    with respx.mock() as router:
        router.get(f"{HIBP}/breaches").respond(200, json=load_fixture("hibp_breaches.json"))

        counts = await tasks.run_sync_breaches(sessionmaker=sessionmaker)

    assert counts["created"] == 7
    assert await session.scalar(select(func.count()).select_from(Breach)) == 7


async def test_sync_breaches_job_reports_hibp_failures(sessionmaker):
    with respx.mock() as router:
        router.get(f"{HIBP}/breaches").respond(500)

        assert await tasks.run_sync_breaches(sessionmaker=sessionmaker) == {"error": "hibp_error"}


async def test_check_domain_job_runs_under_the_given_record(session, sessionmaker, monkeypatch):
    monkeypatch.setattr(events, "publish_realtime", _quiet)
    asset = await monitored_domain(session)
    await hibp_key(session)
    await seed_catalog(session)
    record = await hibp_record(session, asset)
    await session.commit()

    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(200, json=load_fixture("hibp_breacheddomain.json"))

        result = await tasks.run_check_domain(str(asset.id), str(record.id), sessionmaker=sessionmaker)

    assert (result["outcome"], result["new_exposures"]) == ("success", 6)
    assert await session.scalar(select(func.count()).select_from(Exposure)) == 6
    again = await tasks.run_check_domain(str(asset.id), str(record.id), sessionmaker=sessionmaker)
    assert again == {"outcome": "not_run"}


async def test_check_domains_job_sweeps_monitored_domains(session, sessionmaker, monkeypatch):
    monkeypatch.setattr(events, "publish_realtime", _quiet)
    await monitored_domain(session)
    await hibp_key(session)
    await seed_catalog(session)
    await session.commit()

    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(404)

        result = await tasks.run_check_domains(sessionmaker=sessionmaker)

    assert result == {"domains": 1, "succeeded": 1, "failed": 0, "skipped": 0, "new_exposures": 0}
    stmt = select(ProcessingRecord.performed_by_system, ProcessingRecord.outcome)
    assert (await session.execute(stmt)).all() == [("scheduler", "success")]


async def test_expire_job_commits(session, sessionmaker):
    asset = await monitored_domain(session)
    (breach,) = await seed_catalog(session, ["Adobe"])
    exposure = await make_exposure(
        session,
        asset=asset,
        breach=breach,
        status="accepted_risk",
        accepted_until=dt.datetime.now(dt.UTC) + dt.timedelta(days=1),
    )
    await session.commit()

    moved = await tasks.run_expire_accepted_risk(
        sessionmaker=sessionmaker, now=dt.datetime.now(dt.UTC) + dt.timedelta(days=2)
    )

    assert moved == 1
    assert (await session.get(Exposure, exposure.id, populate_existing=True)).status == "triaged"
