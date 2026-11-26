"""Intel Celery tasks: nightly confidence decay / expiry (sentinel.maintenance.ioc_decay) and the OpenSearch rebuild
(sentinel.feeds.ioc_reindex)."""

import datetime as dt

import httpx
import respx
from sqlalchemy import select

from app.intel import tasks
from app.models import AuditLog, EventOutbox, Ioc
from tests.helpers.intel_factories import (
    OS_URL,
    make_allowlist_entry,
    make_feed_source,
    make_intel_ioc,
    opensearch_bulk_responder,
    os_fixture,
)

NOW = dt.datetime(2026, 11, 26, 3, 30, tzinfo=dt.UTC)


async def fresh(session, ioc):
    return (
        await session.execute(select(Ioc).where(Ioc.id == ioc.id).execution_options(populate_existing=True))
    ).scalar_one()


async def updated_ids(session):
    rows = await session.execute(select(EventOutbox.entity_id).where(EventOutbox.event_type == "ioc.updated"))
    return sorted(rows.scalars())


# --------------------------------------------------------------------------- schedule and wiring


def test_beat_schedule_and_queues():
    from app.workers.celery_app import celery_app

    assert tasks.BEAT_SCHEDULE["ioc-decay"]["task"] == "sentinel.maintenance.ioc_decay"
    assert tasks.BEAT_SCHEDULE["ioc-reindex"]["task"] == "sentinel.feeds.ioc_reindex"
    for name, entry in tasks.BEAT_SCHEDULE.items():
        assert celery_app.conf.beat_schedule[name] == entry
        assert entry["task"] in celery_app.tasks
    router = celery_app.amqp.router
    assert router.route({}, "sentinel.maintenance.ioc_decay")["queue"].name == "maintenance"
    assert router.route({}, "sentinel.feeds.ioc_reindex")["queue"].name == "feeds"


def test_task_wrappers_run_the_async_jobs(monkeypatch):
    calls = []

    async def fake_decay():
        calls.append("decay")
        return tasks.DecayCounts(scanned=1)

    async def fake_reindex():
        calls.append("reindex")
        return tasks.ReindexResult(status="disabled")

    monkeypatch.setattr(tasks, "run_decay", fake_decay)
    monkeypatch.setattr(tasks, "reindex_index", fake_reindex)
    assert tasks.ioc_decay.run()["scanned"] == 1
    assert tasks.ioc_reindex.run() == {"status": "disabled", "index": None, "indexed": 0, "caught_up": 0, "removed": ()}
    assert calls == ["decay", "reindex"]


# --------------------------------------------------------------------------- decay


async def test_decay_recomputes_confidence_from_sightings(session, sessionmaker):
    source = await make_feed_source(session, "urlhaus", reliability="B")
    seen = NOW - dt.timedelta(days=7)
    ioc = await make_intel_ioc(session, "ipv4", "45.61.49.78", confidence=80, last_seen=seen, sources=(source,))
    await session.commit()

    counts = await tasks.run_decay(sessionmaker=sessionmaker, now=NOW)

    row = await fresh(session, ioc)
    assert (row.base_confidence, row.confidence) == (68, 34)  # 0.85 x 80 = 68; one 7-day half-life later: 34
    assert row.status == "active" and row.updated_at == NOW
    indicator = row.stix["objects"][0]
    assert indicator["type"] == "indicator" and indicator["confidence"] == 34
    assert await updated_ids(session) == [str(ioc.id)]
    assert (counts.scanned, counts.updated, counts.expired) == (1, 1, 0)


async def test_decay_without_sightings_decays_the_stored_base(session, sessionmaker):
    ioc = await make_intel_ioc(
        session, "url", "http://evil.example/a", confidence=60, last_seen=NOW - dt.timedelta(days=15)
    )
    await session.commit()
    await tasks.run_decay(sessionmaker=sessionmaker, now=NOW)
    row = await fresh(session, ioc)
    assert (row.base_confidence, row.confidence) == (60, 30)


async def test_active_iocs_past_their_ttl_expire(session, sessionmaker):
    stale = dict(last_seen=NOW - dt.timedelta(days=40), expires_at=NOW - dt.timedelta(days=10))
    active = await make_intel_ioc(session, "domain", "stale.evil.example", **stale)
    fp = await make_intel_ioc(session, "domain", "fp.evil.example", status="false_positive", **stale)
    live = await make_intel_ioc(session, "domain", "live.evil.example", last_seen=NOW - dt.timedelta(days=1))
    await session.commit()

    counts = await tasks.run_decay(sessionmaker=sessionmaker, now=NOW)

    assert (await fresh(session, active)).status == "expired"
    assert (await fresh(session, fp)).status == "false_positive"
    assert (await fresh(session, live)).status == "active"
    assert counts.expired == 1


async def test_unchanged_iocs_are_left_alone(session, sessionmaker):
    ioc = await make_intel_ioc(session, "sha256", "a" * 64, confidence=70, last_seen=NOW)
    before = ioc.updated_at
    await session.commit()
    counts = await tasks.run_decay(sessionmaker=sessionmaker, now=NOW)
    assert counts.updated == 0
    assert (await fresh(session, ioc)).updated_at == before
    assert await updated_ids(session) == []


async def test_decay_walks_every_batch_and_skips_fully_decayed_inactive_iocs(session, sessionmaker):
    for i in range(5):
        await make_intel_ioc(
            session,
            "domain",
            f"n{i}.evil.example",
            confidence=50,
            last_seen=NOW - dt.timedelta(days=30),
            expires_at=NOW + dt.timedelta(days=30),
        )
    await make_intel_ioc(session, "domain", "dead.evil.example", status="expired", confidence=0, last_seen=NOW)
    await session.commit()

    counts = await tasks.run_decay(sessionmaker=sessionmaker, now=NOW, batch_size=2)

    assert (counts.scanned, counts.updated) == (5, 5)
    confidences = (await session.execute(select(Ioc.value, Ioc.confidence).where(Ioc.status == "active"))).all()
    assert {c for _, c in confidences} == {25}


async def test_decay_releases_iocs_whose_allowlist_entries_lapsed(session, sessionmaker):
    lapsed = await make_intel_ioc(session, "domain", "pentest.corp.example", status="allowlisted", last_seen=NOW)
    covered = await make_intel_ioc(session, "domain", "cdn.vendor.example", status="allowlisted", last_seen=NOW)
    await make_allowlist_entry(session, "domain", "pentest.corp.example", expires_at=NOW - dt.timedelta(hours=1))
    await make_allowlist_entry(session, "domain_suffix", "vendor.example")
    await session.commit()

    counts = await tasks.run_decay(sessionmaker=sessionmaker, now=NOW)

    assert (await fresh(session, lapsed)).status == "active"
    assert (await fresh(session, covered)).status == "allowlisted"
    assert counts.released == 1
    assert str(lapsed.id) in await updated_ids(session)


async def test_decay_is_audited(session, sessionmaker):
    old = NOW - dt.timedelta(days=90)
    await make_intel_ioc(session, "domain", "old.evil.example", last_seen=old, expires_at=NOW - dt.timedelta(minutes=1))
    await session.commit()
    counts = await tasks.run_decay(sessionmaker=sessionmaker, now=NOW)
    audit = (await session.execute(select(AuditLog).where(AuditLog.action == "ioc.decay"))).scalars().one()
    assert audit.actor_type == "system" and audit.actor_id == "scheduler"
    assert audit.details == {"scanned": 1, "updated": 1, "expired": 1, "released": 0}
    assert counts.expired == 1


# --------------------------------------------------------------------------- reindex


@respx.mock
async def test_reindex_is_a_no_op_when_opensearch_is_disabled(session):
    result = await tasks.reindex_index()
    assert result == tasks.ReindexResult(status="disabled")
    assert not respx.calls


@respx.mock
async def test_reindex_rebuilds_the_index_when_enabled(session, settings_env):
    settings_env(opensearch_url=OS_URL)
    await make_intel_ioc(session)
    await session.commit()
    respx.put(url__regex=rf"{OS_URL}/sentinel-iocs-v1-\d{{14}}$").mock(
        return_value=httpx.Response(200, json=os_fixture("create_index"))
    )
    load = respx.post(f"{OS_URL}/_bulk").mock(side_effect=opensearch_bulk_responder())
    respx.post(url__regex=rf"{OS_URL}/sentinel-iocs-v1-\d{{14}}/_refresh$").mock(
        return_value=httpx.Response(200, json=os_fixture("refresh"))
    )
    respx.get(f"{OS_URL}/_alias/sentinel-iocs").mock(return_value=httpx.Response(404, json=os_fixture("alias_missing")))
    respx.post(f"{OS_URL}/_aliases").mock(return_value=httpx.Response(200, json=os_fixture("acknowledged")))

    result = await tasks.reindex_index()

    assert result.status == "ok" and result.indexed == 1
    assert load.called
