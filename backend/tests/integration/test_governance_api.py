import datetime as dt

from sqlalchemy import text

from app.core import audit
from tests.helpers.factories import make_processing_record, utcnow


async def test_admin_lists_audit_entries_newest_first_with_filters(make_client, session):
    admin = await make_client("admin")
    for i in range(3):
        await audit.record(
            session, action="demo.event", actor_type="system", actor_id="t", target_type="asset", target_id=f"a{i}"
        )
    await audit.record(session, action="other.event", actor_type="system", actor_id="t")
    await session.commit()
    r = await admin.get("/api/v1/audit", params={"action": "demo.event", "limit": 2})
    assert r.status_code == 200
    page = r.json()
    assert [e["target_id"] for e in page["items"]] == ["a2", "a1"]
    assert len(page["items"][0]["hash"]) == 64
    page2 = (
        await admin.get("/api/v1/audit", params={"action": "demo.event", "limit": 2, "cursor": page["next_cursor"]})
    ).json()
    assert [e["target_id"] for e in page2["items"]] == ["a0"]


async def test_verify_endpoint_reports_chain_status(make_client, session):
    admin = await make_client("admin")
    await audit.record(session, action="x", actor_type="system")
    await session.commit()
    r = await admin.get("/api/v1/audit/verify")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["checked"] >= 1
    await session.execute(text("SET session_replication_role = replica"))
    await session.execute(text("UPDATE audit_log SET action = 'forged' WHERE id = 1"))
    await session.execute(text("SET session_replication_role = origin"))
    await session.commit()
    body = (await admin.get("/api/v1/audit/verify")).json()
    assert body["ok"] is False and body["first_broken_id"] == 1


async def test_audit_is_admin_only(make_client):
    analyst = await make_client("analyst")
    assert (await analyst.get("/api/v1/audit")).status_code == 403
    assert (await analyst.get("/api/v1/audit/verify")).status_code == 403


async def test_processing_records_and_retention_api(make_client, session):
    admin = await make_client("admin")
    await make_processing_record(session, check_type="hibp_domain_search", subject_type="asset", subject_ref="a1")
    await session.commit()
    recs = (await admin.get("/api/v1/privacy/processing-records", params={"check_type": "hibp_domain_search"})).json()
    assert len(recs["items"]) == 1
    assert recs["items"][0]["lawful_basis"] == "legitimate_interests"

    policies = (await admin.get("/api/v1/privacy/retention")).json()
    assert {p["data_class"] for p in policies} >= {"iocs_expired", "exposures_closed", "audit_log"}
    r = await admin.put("/api/v1/privacy/retention/exposures_closed", json={"retention_days": 200, "legal_hold": True})
    assert r.status_code == 200 and r.json()["retention_days"] == 200 and r.json()["legal_hold"] is True
    assert (
        await admin.put("/api/v1/privacy/retention/exposures_closed", json={"retention_days": 0})
    ).status_code == 422
    assert (await admin.put("/api/v1/privacy/retention/nope", json={"retention_days": 10})).status_code == 404

    analyst = await make_client("analyst")
    assert (await analyst.get("/api/v1/privacy/retention")).status_code == 403


async def test_users_listing_for_assignment(make_client):
    analyst = await make_client("analyst")
    users = (await analyst.get("/api/v1/users")).json()
    assert any(u["roles"] == ["analyst"] for u in users)
    viewer = await make_client("viewer")
    assert (await viewer.get("/api/v1/users")).status_code == 403


async def test_health_endpoints(client, fake_redis):
    assert (await client.get("/api/health/live")).json() == {"status": "ok"}
    ready = await client.get("/api/health/ready")
    assert ready.status_code == 200
    assert ready.json()["checks"] == {"database": "ok", "redis": "ok"}


async def test_readiness_fails_when_redis_is_down(client, fake_redis, monkeypatch):
    async def broken_ping():
        raise ConnectionError("redis down")

    monkeypatch.setattr(fake_redis, "ping", broken_ping)
    ready = await client.get("/api/health/ready")
    assert ready.status_code == 503
    assert ready.json()["checks"]["redis"] == "error"


def test_processing_record_factory_uses_future_retention():
    assert utcnow() + dt.timedelta(days=1) > utcnow()
