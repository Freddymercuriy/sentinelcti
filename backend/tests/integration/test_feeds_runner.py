"""Feed runner lifecycle with fake connectors and sinks (no network)."""

import datetime as dt
import logging
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import func, select

from app.core.events import emit
from app.feeds import base, runner
from app.feeds.locks import source_lock
from app.models import EventOutbox, FeedRun, ProcessingRecord
from tests.helpers.vulns_factories import get_source, make_feed_run, make_user, set_integration_secret

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)


@pytest.fixture(autouse=True)
def info_logging(caplog):
    """``create_app()`` switches logging to INFO for the rest of the session; behave the same in any order."""
    caplog.set_level(logging.INFO)
    return caplog


@pytest.fixture
def registry(monkeypatch):
    connectors: dict = {}
    sinks: dict = {}
    monkeypatch.setattr(base, "CONNECTORS", connectors)
    monkeypatch.setattr(base, "SINKS", sinks)
    monkeypatch.setattr(base, "_plugins_loaded", True)
    return SimpleNamespace(connectors=connectors, sinks=sinks)


@pytest.fixture
def realtime(monkeypatch):
    published = []

    async def fake_publish(event_type, data):
        published.append((event_type, data))

    monkeypatch.setattr(runner, "publish_realtime", fake_publish)
    return published


def scripted(key, steps, seen=None):
    """Connector class yielding ``steps`` in order; an exception step is raised from ``fetch``."""

    class Scripted:
        async def fetch(self, ctx):
            if seen is not None:
                seen.append(ctx)
            for step in steps:
                if isinstance(step, BaseException):
                    raise step
                yield step

    Scripted.key = key
    return Scripted


def ident(item):
    return getattr(item, "cve_id", None) or item.value


def recording_sink(*, fail_on=None, rejected=0):
    """Writes one outbox row per observation so tests can see what committed and what rolled back."""

    async def sink(ctx, items):
        for item in items:
            if ident(item) == fail_on:
                raise RuntimeError("sink exploded")
            await emit(ctx.session, "test.observation", entity_type="test", entity_id=ident(item), payload={})
        return base.SinkCounts(created=len(items) - rejected, rejected=rejected)

    return sink


def ind(value):
    return base.IndicatorObservation(type="domain", value=value)


def vuln(cve_id):
    return base.VulnerabilityObservation(cve_id=cve_id, kev=True)


async def count(session, model, *where):
    return await session.scalar(select(func.count()).select_from(model).where(*where))


async def observed(session):
    rows = await session.execute(
        select(EventOutbox.entity_id).where(EventOutbox.event_type == "test.observation").order_by(EventOutbox.id)
    )
    return list(rows.scalars())


async def failed_events(session):
    rows = await session.execute(
        select(EventOutbox).where(EventOutbox.event_type == "feed.failed").order_by(EventOutbox.id)
    )
    return list(rows.scalars())


async def test_unknown_source_is_reported_without_a_run(session, registry, realtime):
    outcome = await runner.run_feed("bogus", now=NOW)
    assert outcome.status == "not_found" and outcome.run_id is None
    assert await count(session, FeedRun) == 0 and realtime == []


async def test_source_without_a_valid_lawful_basis_never_runs(session, registry, realtime):
    source = await get_source(session, "cisa_kev")
    source.lawful_basis = "consent"  # a feed can never carry a consent reference
    await session.commit()
    registry.connectors["cisa_kev"] = scripted("cisa_kev", [])
    outcome = await runner.run_feed("cisa_kev", now=NOW)
    assert outcome.status == "failed" and outcome.run_id is None
    assert "consent_ref" in outcome.error
    assert await count(session, FeedRun) == 0 and await count(session, ProcessingRecord) == 0


async def test_disabled_source_does_not_run(session, registry, realtime):
    registry.connectors["misp"] = scripted("misp", [])
    outcome = await runner.run_feed("misp", now=NOW)  # misp is seeded disabled
    assert outcome.status == "disabled" and outcome.run_id is None
    assert await count(session, FeedRun) == 0
    assert await count(session, ProcessingRecord) == 0
    assert realtime == []


async def test_source_requiring_a_key_is_skipped_without_one(session, registry, realtime):
    registry.connectors["urlhaus"] = scripted("urlhaus", [])
    assert (await runner.run_feed("urlhaus", now=NOW)).status == "missing_key"

    await set_integration_secret(session, "abusech", "k-123", enabled=False)
    await session.commit()
    assert (await runner.run_feed("urlhaus", now=NOW)).status == "missing_key"
    assert await count(session, FeedRun) == 0 and realtime == []


async def test_successful_run_commits_batches_cursor_record_and_health(session, registry, realtime):
    await set_integration_secret(session, "abusech", "abuse-secret-key", config={"page_size": 100})
    await session.commit()
    seen = []
    registry.connectors["urlhaus"] = scripted(
        "urlhaus",
        [
            base.Batch(indicators=[ind("a.example"), ind("b.example")], cursor={"since": "2026-11-25T09:00:00Z"}),
            base.Batch(indicators=[ind("c.example")], fetched=5),
        ],
        seen,
    )
    registry.sinks["indicator"] = recording_sink()

    outcome = await runner.run_feed("urlhaus", now=NOW)

    assert outcome.status == "success" and outcome.error is None
    assert (outcome.fetched, outcome.created, outcome.updated, outcome.rejected) == (7, 3, 0, 0)
    ctx = seen[0]
    assert (ctx.source_key, ctx.api_key, ctx.config, ctx.cursor) == (
        "urlhaus",
        "abuse-secret-key",
        {"page_size": 100},
        {},
    )
    assert (ctx.now, ctx.default_confidence, ctx.run_id) == (NOW, 80, outcome.run_id)
    assert isinstance(ctx.client, httpx.AsyncClient) and ctx.client.is_closed

    session.expire_all()
    run = await session.get(FeedRun, outcome.run_id)
    assert (run.status, run.trigger, run.triggered_by, run.error) == ("success", "schedule", None, None)
    assert (run.fetched, run.created, run.updated, run.rejected, run.allowlisted) == (7, 3, 0, 0, 0)
    assert run.started_at == NOW and run.finished_at >= NOW
    record = await session.get(ProcessingRecord, run.processing_record_id)
    assert (record.check_type, record.subject_type, record.subject_ref) == ("feed_ingest", "feed_source", "urlhaus")
    assert (record.lawful_basis, record.lia_ref) == ("legitimate_interests", "LIA-SENTINEL-001")
    assert record.purpose.startswith("Threat intelligence collection")
    assert (record.performed_by, record.performed_by_system) == (None, "scheduler")
    assert record.outcome == "success" and record.finished_at is not None
    assert record.result_summary["created"] == 3 and record.result_summary["fetched"] == 7
    source = await get_source(session, "urlhaus")
    assert source.cursor == {"since": "2026-11-25T09:00:00Z"}
    assert source.last_run_at == source.last_success_at == NOW
    assert source.consecutive_failures == 0
    assert await observed(session) == ["a.example", "b.example", "c.example"]
    assert realtime == [
        ("feed.run_finished", {"source_key": "urlhaus", "status": "success", "created": 3, "updated": 0})
    ]


async def test_record_and_run_are_committed_before_fetching(session, sessionmaker, registry, realtime):
    probe = {}

    class Probe:
        key = "cisa_kev"

        async def fetch(self, ctx):
            async with sessionmaker() as other:
                run = await other.get(FeedRun, ctx.run_id)
                record = await other.get(ProcessingRecord, run.processing_record_id)
                probe.update(run_status=run.status, record_outcome=record.outcome)
            yield base.Batch()

    registry.connectors["cisa_kev"] = Probe
    assert (await runner.run_feed("cisa_kev", now=NOW)).status == "success"
    assert probe == {"run_status": "running", "record_outcome": "running"}


async def test_failure_after_a_committed_batch_is_partial_and_rolls_back_the_in_flight_batch(
    session, registry, realtime
):
    registry.connectors["cisa_kev"] = scripted(
        "cisa_kev",
        [
            base.Batch(vulnerabilities=[vuln("CVE-2024-0001")], cursor={"page": 1}),
            base.Batch(vulnerabilities=[vuln("CVE-2024-0002"), vuln("CVE-2024-0666")], cursor={"page": 2}),
        ],
    )
    registry.sinks["vulnerability"] = recording_sink(fail_on="CVE-2024-0666")

    outcome = await runner.run_feed("cisa_kev", now=NOW)

    assert outcome.status == "partial"
    assert await observed(session) == ["CVE-2024-0001"]
    run = await session.get(FeedRun, outcome.run_id)
    assert (run.status, run.fetched, run.created) == ("partial", 1, 1)
    assert run.error == "RuntimeError: sink exploded" == outcome.error
    assert run.finished_at is not None
    source = await get_source(session, "cisa_kev")
    assert source.cursor == {"page": 1}
    assert (source.consecutive_failures, source.last_run_at, source.last_success_at) == (1, NOW, None)
    record = await session.get(ProcessingRecord, run.processing_record_id)
    assert record.outcome == "partial"
    [event] = await failed_events(session)
    assert (event.entity_type, event.entity_id) == ("feed_run", str(run.id))
    assert event.payload == {
        "source_key": "cisa_kev",
        "run_id": str(run.id),
        "consecutive_failures": 1,
        "error": "RuntimeError: sink exploded",
    }
    assert realtime == [
        ("feed.run_finished", {"source_key": "cisa_kev", "status": "partial", "created": 1, "updated": 0})
    ]


async def test_connector_failure_before_any_batch_is_failed_with_a_sanitized_error(session, registry, realtime):
    await set_integration_secret(session, "abusech", "TOPSECRETKEY42")
    await session.commit()
    boom = httpx.ConnectError(
        "connection refused for https://urlhaus-api.abuse.ch/v1/urls/TOPSECRETKEY42/recent/?auth-key=TOPSECRETKEY42"
    )
    registry.connectors["urlhaus"] = scripted("urlhaus", [boom])
    registry.sinks["indicator"] = recording_sink()

    first = await runner.run_feed("urlhaus", now=NOW)
    second = await runner.run_feed("urlhaus", now=NOW + dt.timedelta(minutes=15))

    assert first.status == second.status == "failed"
    run = await session.get(FeedRun, first.run_id)
    assert run.status == "failed"
    assert run.error.startswith("ConnectError: connection refused for https://urlhaus-api.abuse.ch/v1/urls/")
    assert "TOPSECRETKEY42" not in run.error and "auth-key" not in run.error
    record = await session.get(ProcessingRecord, run.processing_record_id)
    assert record.outcome == "failed"
    source = await get_source(session, "urlhaus")
    assert source.consecutive_failures == 2
    assert source.last_run_at == NOW + dt.timedelta(minutes=15) and source.last_success_at is None
    assert [e.payload["consecutive_failures"] for e in await failed_events(session)] == [1, 2]
    assert all("TOPSECRETKEY42" not in str(e.payload) for e in await failed_events(session))
    assert [m[1]["status"] for m in realtime] == ["failed", "failed"]


async def test_unknown_connector_is_a_failed_run_with_a_clear_error(session, registry, realtime):
    outcome = await runner.run_feed("cisa_kev", now=NOW)
    assert outcome.status == "failed"
    assert "no connector registered" in outcome.error and "cisa_kev" in outcome.error
    run = await session.get(FeedRun, outcome.run_id)
    assert run.status == "failed" and run.error == outcome.error


async def test_missing_sink_fails_the_run(session, registry, realtime):
    registry.connectors["cisa_kev"] = scripted("cisa_kev", [base.Batch(vulnerabilities=[vuln("CVE-2024-3400")])])
    outcome = await runner.run_feed("cisa_kev", now=NOW)
    assert outcome.status == "failed"
    assert "no sink registered" in outcome.error and "vulnerability" in outcome.error


async def test_a_source_that_is_already_running_is_locked(session, registry, realtime):
    registry.connectors["cisa_kev"] = scripted("cisa_kev", [])
    async with source_lock("cisa_kev") as acquired:
        assert acquired
        outcome = await runner.run_feed("cisa_kev", now=NOW)
    assert outcome.status == "locked" and outcome.run_id is None
    assert await count(session, FeedRun) == 0 and realtime == []
    assert (await runner.run_feed("cisa_kev", now=NOW)).status == "success"  # released afterwards


async def test_manual_run_records_the_requesting_user(session, registry, realtime):
    user = await make_user(session)
    await session.commit()
    registry.connectors["cisa_kev"] = scripted("cisa_kev", [])
    outcome = await runner.run_feed("cisa_kev", trigger="manual", triggered_by=user.id, now=NOW)
    run = await session.get(FeedRun, outcome.run_id)
    assert (run.trigger, run.triggered_by) == ("manual", user.id)
    record = await session.get(ProcessingRecord, run.processing_record_id)
    assert (record.performed_by, record.performed_by_system) == (user.id, None)


async def test_optional_key_is_passed_only_when_configured(session, registry, realtime):
    seen = []
    registry.connectors["nvd"] = scripted("nvd", [], seen)
    assert (await runner.run_feed("nvd", now=NOW)).status == "success"
    await set_integration_secret(session, "nvd", "nvd-api-key")
    await session.commit()
    assert (await runner.run_feed("nvd", now=NOW)).status == "success"
    assert [ctx.api_key for ctx in seen] == [None, "nvd-api-key"]


async def test_source_lia_reference_and_previous_cursor_are_used(session, registry, realtime):
    source = await get_source(session, "cisa_kev")
    source.lia_ref = "LIA-FEEDS-7"
    source.cursor = {"catalog_version": "2026.11.20"}
    source.consecutive_failures = 3
    await session.commit()
    seen = []
    registry.connectors["cisa_kev"] = scripted("cisa_kev", [], seen)
    outcome = await runner.run_feed("cisa_kev", now=NOW)
    assert seen[0].cursor == {"catalog_version": "2026.11.20"}
    run = await session.get(FeedRun, outcome.run_id)
    record = await session.get(ProcessingRecord, run.processing_record_id)
    assert record.lia_ref == "LIA-FEEDS-7"
    session.expire_all()
    assert (await get_source(session, "cisa_kev")).consecutive_failures == 0


async def test_runs_left_running_by_a_dead_worker_are_closed(session, registry, realtime):
    stale = await make_feed_run(session, "cisa_kev", status="running", started_at=NOW - dt.timedelta(hours=3))
    stale_id, record_id = stale.id, stale.processing_record_id
    await session.commit()
    registry.connectors["cisa_kev"] = scripted("cisa_kev", [])
    assert (await runner.run_feed("cisa_kev", now=NOW)).status == "success"
    session.expire_all()
    stale = await session.get(FeedRun, stale_id)
    assert stale.status == "failed" and "abandoned" in stale.error and stale.finished_at is not None
    assert (await session.get(ProcessingRecord, record_id)).outcome == "failed"


async def test_auxiliary_connector_runs_leave_schedule_cursor_and_health_alone(session, registry, realtime):
    registry.sinks["vulnerability"] = recording_sink()
    ok = scripted("nvd", [base.Batch(vulnerabilities=[vuln("CVE-2024-3400")], cursor={"aux": 1})])()
    outcome = await runner.run_feed("nvd", connector=ok, now=NOW)
    assert outcome.status == "success" and outcome.created == 1
    source = await get_source(session, "nvd")
    assert (source.cursor, source.last_run_at, source.last_success_at) == ({}, None, None)

    broken = scripted("nvd", [RuntimeError("nvd down")])()
    outcome = await runner.run_feed("nvd", connector=broken, now=NOW)
    assert outcome.status == "failed"
    session.expire_all()
    source = await get_source(session, "nvd")
    assert (source.consecutive_failures, source.last_run_at) == (0, None)
    assert await failed_events(session) == []
    run = await session.get(FeedRun, outcome.run_id)
    assert (run.status, run.error) == ("failed", "RuntimeError: nvd down")


async def test_run_outcomes_are_logged_with_counts_and_sanitized_errors(session, registry, realtime, info_logging):
    registry.sinks["vulnerability"] = recording_sink()
    registry.connectors["cisa_kev"] = scripted("cisa_kev", [base.Batch(vulnerabilities=[vuln("CVE-2024-3400")])])
    ok = await runner.run_feed("cisa_kev", now=NOW)
    registry.connectors["cisa_kev"] = scripted("cisa_kev", [RuntimeError("feed down")])
    failed = await runner.run_feed("cisa_kev", now=NOW)

    logged = {r.getMessage(): r for r in info_logging.records if r.name == "app.feeds.runner"}
    finished = logged["feed run finished"]
    assert (finished.source_key, finished.run_id) == ("cisa_kev", str(ok.run_id))
    assert finished.counts == {"fetched": 1, "created": 1, "updated": 0, "rejected": 0, "allowlisted": 0}
    failure = logged["feed run failed"]
    assert (failure.run_id, failure.status, failure.error) == (str(failed.run_id), "failed", "RuntimeError: feed down")


async def test_plugins_are_loaded_for_auxiliary_runs_too(session, registry, realtime, monkeypatch):
    def load_plugins():  # what discovery does in a fresh worker: the sinks register on import
        registry.sinks["vulnerability"] = recording_sink()

    monkeypatch.setattr(base, "load_plugins", load_plugins)
    aux = scripted("nvd", [base.Batch(vulnerabilities=[vuln("CVE-2024-3400")])])()
    outcome = await runner.run_feed("nvd", connector=aux, now=NOW)
    assert (outcome.status, outcome.created, outcome.error) == ("success", 1, None)
