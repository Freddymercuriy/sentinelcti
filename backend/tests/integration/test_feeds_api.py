import datetime as dt

import pytest
from sqlalchemy import select

from app.feeds import tasks as feed_tasks
from app.models import AuditLog
from app.models.intel import FEED_KEYS
from tests.helpers.vulns_factories import get_source, make_feed_run, set_integration_secret

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)
FEED_FIELDS = {
    "key",
    "name",
    "enabled",
    "reliability",
    "default_confidence",
    "interval_seconds",
    "requires_key",
    "has_key",
    "default_tlp",
    "last_run_at",
    "last_success_at",
    "consecutive_failures",
    "status",
    "last_run",
}
RUN_FIELDS = {
    "id",
    "trigger",
    "status",
    "started_at",
    "finished_at",
    "fetched",
    "created",
    "updated",
    "rejected",
    "allowlisted",
    "error",
    "stats",
}


@pytest.fixture
def enqueued(monkeypatch):
    calls = []

    def fake_enqueue(key, trigger="schedule", triggered_by=None):
        calls.append((key, trigger, triggered_by))

    monkeypatch.setattr(feed_tasks, "enqueue_pull", fake_enqueue)
    return calls


async def audit_entries(session, action):
    rows = await session.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))
    return list(rows.scalars())


async def test_list_feeds_reports_status_key_presence_and_latest_run(make_client, session):
    await set_integration_secret(session, "otx", "otx-secret-key")
    nvd = await get_source(session, "nvd")
    nvd.last_run_at = nvd.last_success_at = NOW
    kev = await get_source(session, "cisa_kev")
    kev.last_run_at = NOW
    kev.consecutive_failures = 2
    await make_feed_run(session, "nvd", status="failed", started_at=NOW - dt.timedelta(hours=2), error="boom")
    latest = await make_feed_run(session, "nvd", started_at=NOW - dt.timedelta(hours=1), fetched=10, created=4)
    await session.commit()
    viewer = await make_client("viewer")

    r = await viewer.get("/api/v1/feeds")

    assert r.status_code == 200, r.text
    feeds = {f["key"]: f for f in r.json()}
    assert [f["key"] for f in r.json()] == list(FEED_KEYS)
    assert set(feeds["nvd"]) == FEED_FIELDS
    assert (feeds["nvd"]["status"], feeds["nvd"]["has_key"], feeds["nvd"]["requires_key"]) == ("ok", False, False)
    assert set(feeds["nvd"]["last_run"]) == RUN_FIELDS
    assert feeds["nvd"]["last_run"]["id"] == str(latest.id)
    assert (feeds["nvd"]["last_run"]["status"], feeds["nvd"]["last_run"]["created"]) == ("success", 4)
    assert feeds["cisa_kev"]["status"] == "failing" and feeds["cisa_kev"]["consecutive_failures"] == 2
    assert feeds["cisa_kev"]["last_run"] is None
    assert (feeds["otx"]["status"], feeds["otx"]["has_key"]) == ("never_run", True)
    assert (feeds["urlhaus"]["status"], feeds["urlhaus"]["has_key"]) == ("missing_key", False)
    assert feeds["misp"]["status"] == "disabled"
    assert feeds["urlhaus"]["reliability"] == "B" and feeds["urlhaus"]["default_confidence"] == 80
    assert "otx-secret-key" not in r.text


async def test_service_clients_cannot_read_feeds(make_client):
    svc = await make_client("service_reader")
    assert (await svc.get("/api/v1/feeds")).status_code == 403


async def test_admin_reconfigures_a_feed_and_the_change_is_audited(make_client, session):
    admin = await make_client("admin")
    r = await admin.patch(
        "/api/v1/feeds/otx",
        json={
            "interval_seconds": 1800,
            "reliability": "B",
            "default_confidence": 65,
            "default_tlp": "green",
            "enabled": False,
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["interval_seconds"], body["reliability"], body["default_confidence"]) == (1800, "B", 65)
    assert (body["default_tlp"], body["enabled"], body["status"]) == ("green", False, "disabled")
    [entry] = await audit_entries(session, "feed.configure")
    assert (entry.target_type, entry.target_id, entry.actor_id) == ("feed_source", "otx", str(admin.login.user_id))
    assert entry.details["changes"]["interval_seconds"] == {"from": 3600, "to": 1800}
    assert entry.details["changes"]["enabled"] == {"from": True, "to": False}


@pytest.mark.parametrize(
    "body",
    [
        {"interval_seconds": 59},
        {"interval_seconds": "hourly"},
        {"reliability": "G"},
        {"reliability": "a"},
        {"default_confidence": 101},
        {"default_confidence": -1},
        {"default_tlp": "white"},
        {"name": "renamed"},
        {"requires_key": False},
    ],
)
async def test_feed_configuration_is_validated(make_client, body):
    admin = await make_client("admin")
    r = await admin.patch("/api/v1/feeds/nvd", json=body)
    assert r.status_code == 422, (body, r.text)


async def test_only_admins_configure_feeds(make_client):
    analyst = await make_client("analyst")
    assert (await analyst.patch("/api/v1/feeds/nvd", json={"enabled": False})).status_code == 403


async def test_unknown_feed_is_not_found(make_client, enqueued):
    admin = await make_client("admin")
    assert (await admin.patch("/api/v1/feeds/nope", json={"enabled": True})).status_code == 404
    assert (await admin.get("/api/v1/feeds/nope/runs")).status_code == 404
    assert (await admin.post("/api/v1/feeds/nope/run")).status_code == 404
    assert enqueued == []


async def test_manual_run_is_queued_for_the_user_and_audited(make_client, session, enqueued):
    analyst = await make_client("analyst")
    r = await analyst.post("/api/v1/feeds/cisa_kev/run")
    assert r.status_code == 202, r.text
    assert r.json() == {"queued": True}
    assert enqueued == [("cisa_kev", "manual", analyst.login.user_id)]
    [entry] = await audit_entries(session, "feed.run")
    assert (entry.target_type, entry.target_id, entry.outcome) == ("feed_source", "cisa_kev", "success")


async def test_manual_run_conflicts_when_the_feed_is_disabled_or_its_key_is_missing(make_client, session, enqueued):
    analyst = await make_client("analyst")
    disabled = await analyst.post("/api/v1/feeds/misp/run")
    assert disabled.status_code == 409 and disabled.json()["error"]["code"] == "conflict"
    assert "disabled" in disabled.json()["error"]["message"]
    keyless = await analyst.post("/api/v1/feeds/urlhaus/run")
    assert keyless.status_code == 409 and "key" in keyless.json()["error"]["message"]
    assert enqueued == [] and await audit_entries(session, "feed.run") == []

    await set_integration_secret(session, "abusech", "abuse-key")
    await session.commit()
    assert (await analyst.post("/api/v1/feeds/urlhaus/run")).status_code == 202


async def test_manual_run_reports_an_unavailable_queue(make_client, session, monkeypatch):
    def broken(*args, **kwargs):
        raise ConnectionError("broker down")

    monkeypatch.setattr(feed_tasks, "enqueue_pull", broken)
    analyst = await make_client("analyst")
    r = await analyst.post("/api/v1/feeds/nvd/run")
    assert r.status_code == 503
    assert await audit_entries(session, "feed.run") == []


async def test_viewers_cannot_trigger_runs(make_client, enqueued):
    viewer = await make_client("viewer")
    assert (await viewer.post("/api/v1/feeds/nvd/run")).status_code == 403
    assert enqueued == []


async def test_run_history_is_newest_first_and_limited(make_client, session):
    oldest = await make_feed_run(session, "nvd", started_at=NOW - dt.timedelta(hours=3))
    middle = await make_feed_run(session, "nvd", status="failed", started_at=NOW - dt.timedelta(hours=2), error="x")
    newest = await make_feed_run(session, "nvd", status="partial", started_at=NOW - dt.timedelta(hours=1))
    await make_feed_run(session, "cisa_kev", started_at=NOW)
    await session.commit()
    viewer = await make_client("viewer")

    r = await viewer.get("/api/v1/feeds/nvd/runs", params={"limit": 2})
    assert r.status_code == 200
    assert [run["id"] for run in r.json()] == [str(newest.id), str(middle.id)]
    assert set(r.json()[0]) == RUN_FIELDS
    every = (await viewer.get("/api/v1/feeds/nvd/runs")).json()
    assert [run["id"] for run in every] == [str(newest.id), str(middle.id), str(oldest.id)]
    assert (await viewer.get("/api/v1/feeds/nvd/runs", params={"limit": 0})).status_code == 422
    assert (await viewer.get("/api/v1/feeds/nvd/runs", params={"limit": 201})).status_code == 422


async def test_built_in_feeds_come_first_then_other_sources_by_name_and_module_filters(make_client, session):
    from tests.helpers.regional_factories import make_regional_source

    await make_regional_source(session, "zeta_rss", name="Alpha news", enabled=False)
    await make_regional_source(session, "aaa_rss", name="Beta news", enabled=False)
    await session.commit()
    viewer = await make_client("viewer")

    every = await viewer.get("/api/v1/feeds")
    assert every.status_code == 200, every.text
    assert [f["key"] for f in every.json()] == [*FEED_KEYS, "zeta_rss", "aaa_rss"]
    assert set(every.json()[-1]) == FEED_FIELDS

    intel = await viewer.get("/api/v1/feeds", params={"module": "intel"})
    assert [f["key"] for f in intel.json()] == list(FEED_KEYS)
    regional = await viewer.get("/api/v1/feeds", params={"module": "regional"})
    assert [f["key"] for f in regional.json()] == ["zeta_rss", "aaa_rss"]
    assert (await viewer.get("/api/v1/feeds", params={"module": "other"})).status_code == 422


async def test_regional_sources_need_a_registered_connector_to_be_enabled_here_too(make_client, session, monkeypatch):
    from app.feeds import base
    from tests.helpers.regional_factories import make_regional_source

    base.load_plugins()
    monkeypatch.delitem(base.CONNECTORS, "onion")  # every connector is registered since stage 6: pretend one is not
    await make_regional_source(session, "onion_site", connector="onion", enabled=False)
    await make_regional_source(session, "cert_page", connector="html", enabled=False)
    await session.commit()
    admin = await make_client("admin")
    r = await admin.patch("/api/v1/feeds/onion_site", json={"enabled": True})
    assert r.status_code == 409 and r.json()["error"]["code"] == "connector_unavailable"
    r = await admin.patch("/api/v1/feeds/cert_page", json={"enabled": True})  # no selector profile yet
    assert r.status_code == 409 and r.json()["error"]["code"] == "config_incomplete"
    assert (await admin.patch("/api/v1/feeds/onion_site", json={"interval_seconds": 7200})).status_code == 200
    assert (await admin.patch("/api/v1/feeds/Bad-Key", json={"enabled": True})).status_code == 422


async def test_a_manual_run_of_a_regional_source_goes_to_the_regional_queue(
    make_client, session, enqueued, monkeypatch
):
    from tests.helpers.regional_factories import make_regional_source

    await make_regional_source(session, "uz_cert_rss", connector="rss", enabled=True)
    await session.commit()
    regional = []
    monkeypatch.setattr(feed_tasks, "enqueue_regional_pull", lambda key, trigger, user: regional.append((key, trigger)))
    analyst = await make_client("analyst")

    assert (await analyst.post("/api/v1/feeds/uz_cert_rss/run")).status_code == 202
    assert regional == [("uz_cert_rss", "manual")] and enqueued == []
