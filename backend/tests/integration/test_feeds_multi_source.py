"""One connector type, many sources: connector resolution by ``feed_sources.connector``, per-source state."""

import datetime as dt
import logging
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from app.core.events import emit
from app.feeds import base, runner
from app.feeds.locks import source_lock
from app.models import EventOutbox, FeedRun, FeedSource, ProcessingRecord
from tests.helpers.regional_factories import REGIONAL_PURPOSE, make_regional_source, report
from tests.helpers.vulns_factories import get_source

NOW = dt.datetime(2026, 12, 2, 10, 0, tzinfo=dt.UTC)


@pytest.fixture(autouse=True)
def info_logging(caplog):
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


class FakeRss:
    """One connector type; what it fetches depends only on the source's own config and cursor."""

    key = "rss"
    seen: list = []

    async def fetch(self, ctx):
        FakeRss.seen.append(ctx)
        page = int(ctx.cursor.get("page", 0)) + 1
        url = ctx.source_config["url"]
        yield base.Batch(
            reports=[report(external_id=f"{ctx.source_key}-{page}", url=f"{url}{page}")],
            cursor={"page": page, "url": url},
        )


def recording_sink(kind):
    async def sink(ctx, items):
        for item in items:
            ident = getattr(item, "external_id", None) or getattr(item, "cve_id", None) or item.value
            await emit(ctx.session, f"test.{kind}", entity_type=ctx.source.key, entity_id=ident, payload={})
        return base.SinkCounts(created=len(items))

    return sink


async def count(session, model, *where):
    return await session.scalar(select(func.count()).select_from(model).where(*where))


async def test_two_sources_sharing_a_connector_keep_their_own_cursor_run_record_and_lock(session, registry, realtime):
    FakeRss.seen = []
    registry.connectors["rss"] = FakeRss
    registry.sinks["report"] = recording_sink("report")
    await make_regional_source(session, "alpha_rss", config={"url": "https://alpha.example/feed/"})
    await make_regional_source(session, "beta_rss", config={"url": "https://beta.example/feed/"})
    await session.commit()

    first_alpha = await runner.run_feed("alpha_rss", now=NOW)
    second_alpha = await runner.run_feed("alpha_rss", now=NOW + dt.timedelta(hours=1))
    first_beta = await runner.run_feed("beta_rss", now=NOW)

    assert [o.status for o in (first_alpha, second_alpha, first_beta)] == ["success"] * 3
    assert [(c.source_key, c.source_config["url"], c.cursor) for c in FakeRss.seen] == [
        ("alpha_rss", "https://alpha.example/feed/", {}),
        ("alpha_rss", "https://alpha.example/feed/", {"page": 1, "url": "https://alpha.example/feed/"}),
        ("beta_rss", "https://beta.example/feed/", {}),
    ]
    assert len({first_alpha.run_id, second_alpha.run_id, first_beta.run_id}) == 3

    session.expire_all()
    alpha = await get_source(session, "alpha_rss")
    beta = await get_source(session, "beta_rss")
    assert alpha.cursor == {"page": 2, "url": "https://alpha.example/feed/"}
    assert beta.cursor == {"page": 1, "url": "https://beta.example/feed/"}
    assert await count(session, FeedRun, FeedRun.source_id == alpha.id) == 2
    assert await count(session, FeedRun, FeedRun.source_id == beta.id) == 1

    records = {}
    for outcome in (first_alpha, second_alpha, first_beta):
        run = await session.get(FeedRun, outcome.run_id)
        records[outcome.run_id] = await session.get(ProcessingRecord, run.processing_record_id)
    assert len({r.id for r in records.values()}) == 3
    for record in records.values():
        assert (record.check_type, record.subject_type) == ("regional_watch", "feed_source")
        assert record.purpose == REGIONAL_PURPOSE and record.lawful_basis == "legitimate_interests"
        assert record.outcome == "success"
    assert sorted(r.subject_ref for r in records.values()) == ["alpha_rss", "alpha_rss", "beta_rss"]

    events = (await session.execute(select(EventOutbox).where(EventOutbox.event_type == "test.report"))).scalars()
    assert sorted((e.entity_type, e.entity_id) for e in events) == [
        ("alpha_rss", "alpha_rss-1"),
        ("alpha_rss", "alpha_rss-2"),
        ("beta_rss", "beta_rss-1"),
    ]


async def test_a_locked_source_does_not_block_another_source_of_the_same_connector(session, registry, realtime):
    registry.connectors["rss"] = FakeRss
    registry.sinks["report"] = recording_sink("report")
    await make_regional_source(session, "alpha_rss")
    await make_regional_source(session, "beta_rss")
    await session.commit()

    async with source_lock("alpha_rss") as acquired:
        assert acquired
        assert (await runner.run_feed("alpha_rss", now=NOW)).status == "locked"
        assert (await runner.run_feed("beta_rss", now=NOW)).status == "success"
    assert (await runner.run_feed("alpha_rss", now=NOW)).status == "success"


async def test_connector_is_resolved_from_the_source_row_not_its_key(session, registry, realtime):
    registry.connectors["rss"] = FakeRss
    registry.sinks["report"] = recording_sink("report")
    await make_regional_source(session, "html_but_rss", connector="html")
    await session.commit()
    outcome = await runner.run_feed("html_but_rss", now=NOW)
    assert outcome.status == "failed"
    assert "no connector registered" in outcome.error and "'html'" in outcome.error


async def test_built_in_feeds_still_use_feed_ingest_records(session, registry, realtime):
    source = await get_source(session, "cisa_kev")
    assert (source.connector, source.module, source.config) == ("cisa_kev", "intel", {})
    registry.connectors["cisa_kev"] = _empty_connector("cisa_kev")
    outcome = await runner.run_feed("cisa_kev", now=NOW)
    run = await session.get(FeedRun, outcome.run_id)
    record = await session.get(ProcessingRecord, run.processing_record_id)
    assert record.check_type == "feed_ingest"


def _empty_connector(key):
    class Empty:
        async def fetch(self, ctx):
            if False:
                yield base.Batch()

    Empty.key = key
    return Empty


async def test_sinks_run_in_a_fixed_order_and_missing_report_sink_fails(session, registry, realtime):
    order = []

    def tracking(kind):
        async def sink(ctx, items):
            order.append(kind)
            return base.SinkCounts(created=len(items))

        return sink

    class Mixed:
        key = "rss"

        async def fetch(self, ctx):
            yield base.Batch(
                reports=[report()],
                vulnerabilities=[base.VulnerabilityObservation(cve_id="CVE-2026-0001")],
                indicators=[base.IndicatorObservation(type="domain", value="bad.example")],
            )

    registry.connectors["rss"] = Mixed
    for kind in ("report", "vulnerability", "indicator"):
        registry.sinks[kind] = tracking(kind)
    await make_regional_source(session, "mixed_rss")
    await session.commit()
    outcome = await runner.run_feed("mixed_rss", now=NOW)
    assert (outcome.status, outcome.fetched, outcome.created) == ("success", 3, 3)
    assert order == ["indicator", "vulnerability", "report"]

    del registry.sinks["report"]
    outcome = await runner.run_feed("mixed_rss", now=NOW)
    assert outcome.status == "failed" and "no sink registered for report" in outcome.error


async def test_database_enforces_key_pattern_connector_and_module(session):
    good = FeedSource(key="kun_uz", name="kun.uz", connector="rss", module="regional")
    session.add(good)
    await session.flush()
    assert good.config == {}
    await session.rollback()

    for bad in (
        {"key": "Bad-Key", "connector": "rss", "module": "regional"},
        {"key": "x" * 49, "connector": "rss", "module": "regional"},
        {"key": "ok_key", "connector": "ftp", "module": "regional"},
        {"key": "ok_key", "connector": "rss", "module": "other"},
    ):
        async with session.begin_nested():
            session.add(FeedSource(name="bad", **bad))
            with pytest.raises(IntegrityError):
                await session.flush()
    await session.rollback()


async def test_connector_defaults_to_the_key_for_orm_inserts(session):
    await session.execute(text("DELETE FROM feed_sources WHERE key = 'misp'"))
    source = FeedSource(key="misp", name="MISP")
    session.add(source)
    await session.flush()
    assert (source.connector, source.module, source.config) == ("misp", "intel", {})
    row = await session.execute(text("SELECT connector FROM feed_sources WHERE key = 'nvd'"))
    assert row.scalar_one() == "nvd"
