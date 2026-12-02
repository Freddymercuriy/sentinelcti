import datetime as dt
import uuid

import pytest

from app.feeds import status, tasks
from app.feeds.runner import RunOutcome
from tests.helpers.vulns_factories import get_source, make_feed_run, set_integration_secret

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)


@pytest.fixture
def enqueued(monkeypatch):
    calls = []

    def fake_enqueue(key, trigger="schedule", triggered_by=None):
        calls.append((key, trigger, triggered_by))

    monkeypatch.setattr(tasks, "enqueue_pull", fake_enqueue)
    return calls


async def test_scheduler_enqueues_enabled_never_run_sources_that_have_their_keys(session, enqueued):
    due = await tasks.schedule_due(now=NOW)
    # misp is disabled; abuse.ch and OTX sources have no key yet
    assert sorted(due) == ["cisa_kev", "nvd"]
    assert sorted(enqueued) == [("cisa_kev", "schedule", None), ("nvd", "schedule", None)]


async def test_scheduler_respects_each_sources_interval(session, enqueued):
    await set_integration_secret(session, "abusech", "abuse-key")
    (await get_source(session, "nvd")).last_run_at = NOW - dt.timedelta(minutes=30)  # interval 1 h: not due
    (await get_source(session, "cisa_kev")).last_run_at = NOW - dt.timedelta(seconds=3600)  # exactly due
    (await get_source(session, "urlhaus")).last_run_at = NOW - dt.timedelta(minutes=10)  # interval 15 min
    (await get_source(session, "threatfox")).last_run_at = NOW - dt.timedelta(minutes=16)
    await session.commit()

    due = await tasks.schedule_due(now=NOW)

    assert sorted(due) == ["cisa_kev", "malwarebazaar", "threatfox"]


async def test_scheduler_skips_a_source_while_a_recent_run_is_in_progress(session, enqueued):
    await make_feed_run(session, "nvd", status="running", started_at=NOW - dt.timedelta(minutes=5))
    await session.commit()
    assert sorted(await tasks.schedule_due(now=NOW)) == ["cisa_kev"]

    # a run that has been "running" for hours belongs to a dead worker and must not block the schedule
    assert sorted(await tasks.schedule_due(now=NOW + dt.timedelta(hours=3))) == ["cisa_kev", "nvd"]


async def test_feed_status_and_key_helpers(session):
    await set_integration_secret(session, "otx", "otx-key")
    await set_integration_secret(session, "abusech", None)  # integration without a secret
    await session.commit()
    configured = await status.configured_integrations(session, ["otx", "abusech", "nvd", None])
    assert configured == {"otx"}

    otx, urlhaus, misp = [await get_source(session, k) for k in ("otx", "urlhaus", "misp")]
    assert status.has_key(otx, configured) and not status.has_key(urlhaus, configured)
    assert status.feed_status(misp, has_key=False) == "disabled"
    assert status.feed_status(urlhaus, has_key=False) == "missing_key"
    assert status.feed_status(otx, has_key=True) == "never_run"
    otx.last_run_at = NOW
    otx.consecutive_failures = 2
    assert status.feed_status(otx, has_key=True) == "failing"
    otx.consecutive_failures = 0
    assert status.feed_status(otx, has_key=True) == "ok"
    assert status.is_due(otx, NOW + dt.timedelta(seconds=3600)) and not status.is_due(otx, NOW)


def test_pull_task_runs_the_feed_and_returns_a_json_friendly_outcome(monkeypatch):
    calls = []
    run_id = uuid.uuid4()

    async def fake_run_feed(key, *, trigger, triggered_by):
        calls.append((key, trigger, triggered_by))
        return RunOutcome(key, "success", run_id=run_id, fetched=3, created=2)

    monkeypatch.setattr(tasks, "run_feed", fake_run_feed)
    user = uuid.uuid4()

    result = tasks.pull.run("nvd", "manual", str(user))

    assert calls == [("nvd", "manual", user)]
    assert result["status"] == "success" and result["run_id"] == str(run_id) and result["created"] == 2
    assert tasks.pull.run("cisa_kev")["status"] == "success"
    assert calls[-1] == ("cisa_kev", "schedule", None)


def test_enqueue_pull_sends_json_serializable_arguments(monkeypatch):
    sent = []
    monkeypatch.setattr(tasks.pull, "delay", lambda *args: sent.append(args))
    user = uuid.uuid4()
    tasks.enqueue_pull("otx", trigger="manual", triggered_by=user)
    tasks.enqueue_pull("nvd")
    assert sent == [("otx", "manual", str(user)), ("nvd", "schedule", None)]


def test_tasks_are_registered_and_scheduled_every_minute():
    from app.workers.celery_app import celery_app

    assert tasks.BEAT_SCHEDULE["feeds-schedule"] == {"task": "sentinel.feeds.schedule", "schedule": 60.0}
    assert {"sentinel.feeds.schedule", "sentinel.feeds.pull"} <= set(celery_app.tasks)
    assert celery_app.amqp.router.route({}, "sentinel.feeds.schedule")["queue"].name == "feeds"


async def test_regional_sources_are_pulled_on_the_regional_queue(session, enqueued, monkeypatch):
    from tests.helpers.regional_factories import make_regional_source

    await make_regional_source(session, "uz_cert_rss", connector="rss")
    await session.commit()
    regional = []
    monkeypatch.setattr(tasks, "enqueue_regional_pull", lambda key, *a: regional.append(key))

    due = await tasks.schedule_due(now=NOW)

    assert sorted(due) == ["cisa_kev", "nvd", "uz_cert_rss"]
    assert regional == ["uz_cert_rss"] and "uz_cert_rss" not in {k for k, _, _ in enqueued}


def test_enqueue_regional_pull_sends_the_regional_task(monkeypatch):
    from app.workers.celery_app import celery_app

    sent = []
    monkeypatch.setattr(celery_app, "send_task", lambda name, args: sent.append((name, args)))
    user = uuid.uuid4()
    tasks.enqueue_regional_pull("uz_cert_rss", "manual", user)
    assert sent == [("sentinel.regional.pull", ["uz_cert_rss", "manual", str(user)])]
