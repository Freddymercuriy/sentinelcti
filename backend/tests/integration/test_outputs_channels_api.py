"""/api/v1/channels: CRUD with save-time validation, write-only encrypted secrets, test sends, audit."""

from __future__ import annotations

import json
import uuid

import httpx
import pytest
import respx
from sqlalchemy import select

from app.core import crypto
from app.models import AuditLog, NotificationChannel
from tests.helpers.outputs_factories import HMAC_KEY, SLACK_HOOK, fake_dns

HOOK_URL = "https://soar.example.com/hooks/sentinel"


@pytest.fixture
def dns(monkeypatch):
    return fake_dns(monkeypatch)


def webhook_body(**kw):
    body = {"type": "webhook", "name": "SOAR webhook", "config": {"url": HOOK_URL}, "secret": HMAC_KEY}
    body.update(kw)
    return body


async def audit_rows(session, prefix="channel."):
    stmt = select(AuditLog).where(AuditLog.action.startswith(prefix)).order_by(AuditLog.id)
    return list((await session.execute(stmt)).scalars())


async def stored(session, channel_id) -> NotificationChannel:
    stmt = (
        select(NotificationChannel)
        .where(NotificationChannel.id == channel_id)
        .execution_options(populate_existing=True)
    )
    return (await session.execute(stmt)).scalar_one()


async def test_channel_crud_keeps_secrets_write_only(session, make_client, dns):
    admin = await make_client("admin")

    r = await admin.post("/api/v1/channels", json=webhook_body(min_severity="high"))
    assert r.status_code == 201, r.text
    out = r.json()
    channel_id = out["id"]
    assert set(out) == {
        "id",
        "type",
        "name",
        "enabled",
        "min_severity",
        "config",
        "has_secret",
        "secret_fingerprint",
        "created_at",
        "updated_at",
    }
    assert (out["type"], out["name"], out["enabled"], out["min_severity"]) == ("webhook", "SOAR webhook", True, "high")
    assert out["config"] == {"url": HOOK_URL}
    assert out["has_secret"] is True and out["secret_fingerprint"] == crypto.secret_fingerprint(HMAC_KEY)
    assert HMAC_KEY not in r.text

    row = await stored(session, channel_id)
    assert row.secret_ciphertext and HMAC_KEY not in row.secret_ciphertext
    assert await crypto.decrypt_secret(row.secret_ciphertext, context=f"channel:{channel_id}") == HMAC_KEY
    assert row.created_by == admin.login.user_id

    listing = await admin.get("/api/v1/channels")
    assert listing.status_code == 200 and [c["id"] for c in listing.json()] == [channel_id]
    assert "secret_ciphertext" not in listing.text and HMAC_KEY not in listing.text

    body = webhook_body(name="SOAR webhook (prod)", enabled=False)
    del body["secret"]
    r = await admin.put(f"/api/v1/channels/{channel_id}", json=body)
    assert r.status_code == 200, r.text
    assert (r.json()["name"], r.json()["enabled"], r.json()["has_secret"]) == ("SOAR webhook (prod)", False, True)
    assert r.json()["secret_fingerprint"] == crypto.secret_fingerprint(HMAC_KEY)
    assert (await stored(session, channel_id)).secret_ciphertext == row.secret_ciphertext

    rotated = "whsec-rotated-0a1b2c3d4e5f6a7b"
    r = await admin.put(f"/api/v1/channels/{channel_id}", json=webhook_body(secret=rotated))
    assert r.status_code == 200 and r.json()["secret_fingerprint"] == crypto.secret_fingerprint(rotated)
    row = await stored(session, channel_id)
    assert await crypto.decrypt_secret(row.secret_ciphertext, context=f"channel:{channel_id}") == rotated

    assert (await admin.delete(f"/api/v1/channels/{channel_id}")).status_code == 204
    assert (await admin.get("/api/v1/channels")).json() == []
    assert (await admin.delete(f"/api/v1/channels/{channel_id}")).status_code == 404

    audits = await audit_rows(session)
    assert [a.action for a in audits] == ["channel.create", "channel.update", "channel.update", "channel.delete"]
    assert all(a.target_type == "channel" and a.target_id == channel_id for a in audits)
    dumped = json.dumps([a.details for a in audits])
    assert HMAC_KEY not in dumped and rotated not in dumped and "local:v1:" not in dumped
    assert audits[1].details["secret_changed"] is False and audits[2].details["secret_changed"] is True


async def test_validation_errors(session, make_client, dns):
    admin = await make_client("admin")
    cases = [
        {"type": "slack", "name": "Slack", "config": {}, "secret": "https://example.com/services/T/B/x"},
        {"type": "slack", "name": "Slack", "config": {}},
        webhook_body(config={"url": "https://10.0.0.8/hook"}),
        webhook_body(secret="short"),
        webhook_body(type="pagerduty"),
        webhook_body(min_severity="urgent"),
        webhook_body(extra=True),
        {"type": "email", "name": "Mail", "config": {"recipients": ["not-an-email"]}},
        {"type": "syslog_cef", "name": "SIEM", "config": {"host": "siem.example.com", "port": 6514}},
        webhook_body(name=""),
    ]
    for body in cases:
        r = await admin.post("/api/v1/channels", json=body)
        assert r.status_code == 422, (body, r.text)
        assert r.json()["error"]["code"] == "validation_error"
        assert "https://example.com/services" not in r.text
    assert (await session.execute(select(NotificationChannel))).scalars().all() == []

    assert (await admin.post("/api/v1/channels", json=webhook_body())).status_code == 201
    duplicate = await admin.post("/api/v1/channels", json=webhook_body())
    assert duplicate.status_code == 409 and duplicate.json()["error"]["code"] == "conflict"


async def test_put_validates_with_the_kept_secret_and_404s(session, make_client, dns):
    admin = await make_client("admin")
    channel_id = (await admin.post("/api/v1/channels", json=webhook_body())).json()["id"]
    body = webhook_body(config={"url": "https://169.254.169.254/latest"})
    del body["secret"]
    assert (await admin.put(f"/api/v1/channels/{channel_id}", json=body)).status_code == 422
    missing = await admin.put(f"/api/v1/channels/{uuid.uuid4()}", json=webhook_body())
    assert missing.status_code == 404


async def test_changing_to_a_type_without_secret_drops_the_old_secret(session, make_client, dns):
    admin = await make_client("admin")
    channel_id = (await admin.post("/api/v1/channels", json=webhook_body())).json()["id"]
    body = {"type": "email", "name": "SOC mail", "config": {"recipients": ["soc@example.com"]}}
    r = await admin.put(f"/api/v1/channels/{channel_id}", json=body)
    assert r.status_code == 200, r.text
    assert (r.json()["has_secret"], r.json()["secret_fingerprint"]) == (False, None)
    assert (await stored(session, channel_id)).secret_ciphertext is None


async def test_email_recipients_are_masked_in_the_audit_log(session, make_client):
    admin = await make_client("admin")
    body = {"type": "email", "name": "SOC mail", "config": {"recipients": ["jane.roe@example.com"]}}
    assert (await admin.post("/api/v1/channels", json=body)).status_code == 201
    (audit,) = await audit_rows(session)
    assert "jane.roe@" not in json.dumps(audit.details) and "j***@example.com" in json.dumps(audit.details)


async def test_permissions(session, make_client, dns):
    admin = await make_client("admin")
    channel_id = (await admin.post("/api/v1/channels", json=webhook_body())).json()["id"]
    analyst = await make_client("analyst")
    assert (await analyst.get("/api/v1/channels")).status_code == 200
    assert (await analyst.post("/api/v1/channels", json=webhook_body(name="x"))).status_code == 403
    assert (await analyst.post(f"/api/v1/channels/{channel_id}/test")).status_code == 403
    assert (await analyst.delete(f"/api/v1/channels/{channel_id}")).status_code == 403
    viewer = await make_client("viewer")
    assert (await viewer.get("/api/v1/channels")).status_code == 403


@respx.mock
async def test_test_endpoint_sends_a_synthetic_message_and_is_audited(session, make_client, dns):
    admin = await make_client("admin")
    channel_id = (await admin.post("/api/v1/channels", json=webhook_body())).json()["id"]
    route = respx.post(HOOK_URL).mock(side_effect=[httpx.Response(200), httpx.Response(500, text="boom")])

    ok = await admin.post(f"/api/v1/channels/{channel_id}/test")
    assert ok.status_code == 200 and ok.json() == {"ok": True}
    payload = json.loads(route.calls.last.request.content)
    assert payload["type"] == "test" and payload["event_type"] == "channel.test" and payload["severity"] == "info"

    failed = await admin.post(f"/api/v1/channels/{channel_id}/test")
    assert failed.status_code == 200
    assert failed.json()["ok"] is False and "500" in failed.json()["error"]

    tests = [a for a in await audit_rows(session) if a.action == "channel.test"]
    assert [(a.outcome, a.details["ok"]) for a in tests] == [("success", True), ("error", False)]
    assert HMAC_KEY not in json.dumps([a.details for a in tests])
    assert (await admin.post(f"/api/v1/channels/{uuid.uuid4()}/test")).status_code == 404


@respx.mock
async def test_test_endpoint_never_leaks_the_slack_webhook_url(session, make_client, dns):
    admin = await make_client("admin")
    r = await admin.post(
        "/api/v1/channels", json={"type": "slack", "name": "SOC Slack", "config": {}, "secret": SLACK_HOOK}
    )
    assert r.status_code == 201, r.text
    respx.post(SLACK_HOOK).mock(return_value=httpx.Response(404, text="no_service"))
    result = await admin.post(f"/api/v1/channels/{r.json()['id']}/test")
    assert result.json()["ok"] is False and "no_service" in result.json()["error"]
    assert "/services/" not in result.text
