"""Module 8 stage 6 (onion listings): registry rules, enabling, queues, a stored claim and the API flags.

No Tor: the onion connector reads from ``FakeTor`` (tests/helpers/fake_tor.py) on 127.0.0.1. Every onion address
here is an obvious placeholder ("a" * 56); none is real.
"""

import datetime as dt

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.core.privacy import SYSTEM_PURPOSES
from app.feeds import runner
from app.feeds import tasks as feed_tasks
from app.models import AuditLog, FeedRun, ProcessingRecord, RegionalItem, RegionalSettings
from app.regional import dictionary
from app.regional import tasks as regional_tasks
from app.regional.egress import MTPROTO_COMMENT, ONION_COMMENT, egress_comments, egress_hosts
from app.regional.llm.fake import FakeProvider
from app.regional.pipeline import process as pipeline
from app.workers.celery_app import celery_app
from tests.helpers.fake_tor import FakeTor, html
from tests.helpers.regional_factories import make_item, make_profile, make_regional_source

ONION = "a" * 56 + ".onion"
BASE = f"http://{ONION}"
NOW = dt.datetime.now(dt.UTC).replace(microsecond=0)
PROFILE = {
    "base_url": BASE,
    "list_paths": ["/"],
    "group": "ExampleLocker",
    "item_selector": "article.post",
    "victim_selector": ".victim",
    "date_selector": "time",
    "summary_selector": ".desc",
    "min_interval_seconds": 5,
}
SOURCE = {
    "key": "example_onion",
    "name": "Example leak site",
    "connector": "onion",
    "config": PROFILE,
    "reliability": "D",
    "source_type": "onion_site",
    "legal_ref": "LEGAL-ONION-2026-01",
    "country_focus": ["UZ"],
}
LISTING = """<html><body><article class="post">
  <h2 class="victim">Example Bank Uzbekistan</h2>
  <time datetime="2026-11-30T08:00:00Z">30.11.2026</time>
  <p class="desc">Example Bank Uzbekistan (Toshkent): 120 GB. Write to ceo@bank.example.uz, call +998 90 123 45 67.</p>
</article></body></html>"""


@pytest.fixture(autouse=True)
def _fresh(monkeypatch, fake_redis):
    dictionary.invalidate_cache()
    monkeypatch.setattr(pipeline, "enqueue_nvd_lookup", lambda ids: None)
    yield
    dictionary.invalidate_cache()


@pytest.fixture
def sent(monkeypatch):
    calls = []

    def send_task(name, args=None, **kwargs):
        calls.append((name, args, kwargs))

    monkeypatch.setattr(celery_app, "send_task", send_task)
    return calls


@pytest_asyncio.fixture
async def fake_tor():
    tor = await FakeTor().start()
    yield tor
    await tor.close()


async def onion_source(session, *, enabled=True, **kw):
    source = await make_regional_source(
        session,
        "example_onion",
        connector="onion",
        enabled=enabled,
        config=PROFILE,
        purpose=SYSTEM_PURPOSES["darkweb_watch"],
        **kw,
    )
    await make_profile(session, source, source_type="onion_site", publication_policy="never", country_focus=["UZ"])
    return source


# --------------------------------------------------------------------------- registry


async def test_only_admins_register_onion_sources_and_their_policy_is_locked_to_never(make_client, session):
    for role in ("viewer", "analyst"):
        client = await make_client(role)
        assert (await client.post("/api/v1/regional/sources", json=SOURCE)).status_code == 403
    admin = await make_client("admin")

    resp = await admin.post("/api/v1/regional/sources", json=SOURCE | {"publication_policy": "review"})
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "publication_policy_locked"
    assert "never published" in resp.json()["error"]["message"]
    assert (await admin.post("/api/v1/regional/sources", json=SOURCE | {"source_type": "news"})).status_code == 422
    no_legal_ref = {k: v for k, v in SOURCE.items() if k != "legal_ref"}
    assert (await admin.post("/api/v1/regional/sources", json=no_legal_ref)).status_code == 422

    resp = await admin.post("/api/v1/regional/sources", json=SOURCE)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["enabled"] is False and body["connector_available"] is True and body["warnings"] == []
    assert body["purpose"] == SYSTEM_PURPOSES["darkweb_watch"]
    assert body["profile"]["publication_policy"] == "never"
    assert body["profile"]["source_family"] == "leaksite:examplelocker"

    resp = await admin.patch("/api/v1/regional/sources/example_onion", json={"publication_policy": "auto"})
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "publication_policy_locked"
    assert (
        await admin.patch("/api/v1/regional/sources/example_onion", json={"source_type": "news"})
    ).status_code == 422
    assert (await admin.patch("/api/v1/regional/sources/example_onion", json={"legal_ref": None})).status_code == 422


async def test_enabling_warns_when_an_enabled_ransomwarelive_source_reports_the_group(make_client, session):
    admin = await make_client("admin")
    assert (await admin.post("/api/v1/regional/sources", json=SOURCE)).status_code == 201
    resp = await admin.post("/api/v1/regional/sources/example_onion/enable")
    assert resp.status_code == 200 and resp.json()["enabled"] is True and resp.json()["warnings"] == []
    assert (await admin.post("/api/v1/regional/sources/example_onion/disable")).status_code == 200

    aggregator = await make_regional_source(session, "rl_central_asia", connector="ransomwarelive", config={})
    await make_item(session, aggregator, actors=["examplelocker"])
    await session.commit()
    resp = await admin.post("/api/v1/regional/sources/example_onion/enable")
    assert resp.status_code == 200 and resp.json()["enabled"] is True  # a warning, not a refusal
    [warning] = resp.json()["warnings"]
    assert "rl_central_asia" in warning and "ExampleLocker" in warning

    assert (await admin.post("/api/v1/regional/sources/example_onion/disable")).status_code == 200
    no_group = {k: v for k, v in PROFILE.items() if k != "group"}
    assert (await admin.patch("/api/v1/regional/sources/example_onion", json={"config": no_group})).status_code == 200
    [generic] = (await admin.post("/api/v1/regional/sources/example_onion/enable")).json()["warnings"]
    assert "config.group" in generic

    rows = await session.scalars(
        select(AuditLog).where(AuditLog.action == "regional.source.enable").order_by(AuditLog.id)
    )
    assert [row.details.get("warnings") for row in rows] == [None, [warning], [generic]]


async def test_onion_sources_are_enabled_only_through_the_regional_registry(make_client, session):
    await onion_source(session, enabled=False)
    await session.commit()
    admin = await make_client("admin")
    resp = await admin.patch("/api/v1/feeds/example_onion", json={"enabled": True})
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "regional_configure_required"
    assert (await admin.patch("/api/v1/feeds/example_onion", json={"interval_seconds": 7200})).status_code == 200


# --------------------------------------------------------------------------- queues


async def test_a_manual_run_goes_to_the_darkweb_queue_and_waits_there_once(make_client, session, sent):
    await onion_source(session)
    await session.commit()
    analyst = await make_client("analyst")

    assert (await analyst.post("/api/v1/feeds/example_onion/run")).status_code == 202
    assert (await analyst.post("/api/v1/feeds/example_onion/run")).status_code == 202  # still waiting: not sent again

    user = str(analyst.login.user_id)
    assert sent == [("sentinel.darkweb.pull", ["example_onion", "manual", user], {"expires": 3600})]


async def test_the_scheduler_sends_onion_sources_only_to_the_darkweb_queue(session, sent, monkeypatch, fake_redis):
    await onion_source(session, interval_seconds=7200)
    await make_regional_source(session, "uz_cert_rss", connector="rss")
    await session.commit()
    regional, default = [], []
    monkeypatch.setattr(feed_tasks, "enqueue_regional_pull", lambda key, *a: regional.append(key))
    monkeypatch.setattr(feed_tasks, "enqueue_pull", lambda key, *a: default.append(key))

    for _ in range(3):  # beat ticks while no darkweb worker runs: the onion source stays due
        assert "example_onion" in await feed_tasks.schedule_due(now=NOW)

    assert sent == [("sentinel.darkweb.pull", ["example_onion", "schedule", None], {"expires": 7200})]
    assert regional == ["uz_cert_rss"] * 3 and "example_onion" not in default
    assert 7000 < await fake_redis.ttl("darkweb:queued:example_onion") <= 7200


async def test_a_failed_send_does_not_leave_the_marker_behind(session, monkeypatch, fake_redis):
    def broken(name, args=None, **kwargs):
        raise ConnectionError("broker down")

    monkeypatch.setattr(celery_app, "send_task", broken)
    with pytest.raises(ConnectionError):
        await feed_tasks.enqueue_darkweb_pull("example_onion")
    assert await fake_redis.exists("darkweb:queued:example_onion") == 0


async def test_onion_sources_run_only_on_the_darkweb_worker(session, monkeypatch, fake_redis):
    await onion_source(session)
    await make_regional_source(session, "uz_cert_rss", connector="rss")
    await session.commit()
    ran = []

    async def fake_run_feed(key, **kw):
        ran.append(key)
        return runner.RunOutcome(key, "success")

    monkeypatch.setattr(regional_tasks, "run_feed", fake_run_feed)
    await fake_redis.set("darkweb:queued:example_onion", "1")

    refused = await regional_tasks.pull_source("example_onion")
    assert refused["status"] == "refused" and refused["error"] == "onion sources run on the darkweb worker only"
    assert (await regional_tasks.pull_onion_source("uz_cert_rss"))["status"] == "refused"
    assert ran == []
    assert (await regional_tasks.pull_onion_source("example_onion", "manual"))["status"] == "success"
    assert ran == ["example_onion"] and await fake_redis.exists("darkweb:queued:example_onion") == 0


def test_darkweb_tasks_are_routed_to_the_darkweb_queue_only():
    from app.workers.celery_app import QUEUES

    assert "darkweb" in QUEUES and "sentinel.darkweb.pull" in celery_app.tasks
    assert celery_app.amqp.router.route({}, "sentinel.darkweb.pull")["queue"].name == "darkweb"
    assert celery_app.amqp.router.route({}, "sentinel.regional.pull")["queue"].name == "regional"


# --------------------------------------------------------------------------- a run end to end


async def test_an_onion_run_stores_a_masked_claim_that_never_reaches_an_llm(
    make_client, session, settings_env, fake_tor, monkeypatch
):
    async def no_publish(event_type, data):
        return None

    settings_env(darkweb_proxy_url=fake_tor.url)
    monkeypatch.setattr(runner, "publish_realtime", no_publish)
    fake_tor.pages["/"] = html(LISTING)
    await onion_source(session)
    await session.commit()

    outcome = await runner.run_feed("example_onion", now=NOW)

    assert outcome.status == "success", outcome
    assert fake_tor.connects == [(3, ONION, 80)] and len(fake_tor.requests) == 1
    session.expire_all()
    [item] = (await session.scalars(select(RegionalItem))).all()
    run = await session.get(FeedRun, outcome.run_id)
    assert (await session.get(ProcessingRecord, run.processing_record_id)).check_type == "darkweb_watch"
    assert item.title == "ExampleLocker leak site claims an attack on an organisation"
    assert item.canonical_url is None and item.url_sha256 is None and item.external_id.startswith("onion:")
    assert item.is_claim is True and item.actors == ["ExampleLocker"]
    assert item.claimed_victim == "Example Bank Uzbekistan"
    assert item.snippet.startswith("ExampleLocker leak site claims an attack on an organisation. This is an unverified")
    assert "[claimed victim] (Toshkent): 120 GB. Write to [EMAIL], call [PHONE]." in item.snippet
    assert "Example Bank" not in item.snippet and "ceo@" not in item.snippet

    row = await session.get(RegionalSettings, 1)
    row.llm = {**(row.llm or {}), "enabled": True, "telegram_content_allowed": True, "telegram_legal_ref": "LEGAL-1"}
    await session.commit()
    provider = FakeProvider()
    await pipeline.process_items([item.id], provider=provider, now=NOW, lock_wait=0)
    assert provider.calls == []  # no setting opens the onion gate
    item = await session.get(RegionalItem, item.id, populate_existing=True)
    assert item.classifier == "rules" and item.classify_note == "onion_gate" and item.incident_id is not None

    viewer = await make_client("viewer")
    [incident] = (await viewer.get("/api/v1/regional/incidents")).json()["items"]
    assert incident["onion"] is True and incident["telegram"] is False
    resp = await viewer.get(f"/api/v1/regional/incidents/{incident['id']}")
    detail = resp.json()
    assert detail["onion"] is True and detail["items"][0]["connector"] == "onion"
    assert ONION not in resp.text and "Example Bank" not in detail["title"]


async def test_a_run_outside_the_darkweb_worker_fails_without_contacting_anything(session, fake_tor, monkeypatch):
    async def no_publish(event_type, data):
        return None

    monkeypatch.setattr(runner, "publish_realtime", no_publish)
    await onion_source(session)  # SENTINEL_DARKWEB_PROXY_URL is not set here
    await session.commit()

    outcome = await runner.run_feed("example_onion", now=NOW)

    assert outcome.status == "failed" and "TorUnavailable" in outcome.error and ONION not in outcome.error
    assert fake_tor.connects == []


# --------------------------------------------------------------------------- egress list


async def test_onion_hosts_never_enter_the_egress_allowlist(session):
    await onion_source(session)
    await session.commit()
    assert await egress_hosts(session) == []
    assert await egress_comments(session) == [ONION_COMMENT]

    await make_regional_source(session, "tg_mtproto", connector="telegram_mtproto", config={"username": "example_ch"})
    await session.commit()
    assert await egress_comments(session) == [MTPROTO_COMMENT, ONION_COMMENT]
