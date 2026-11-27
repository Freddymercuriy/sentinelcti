"""End to end: an outbox event becomes an alert through the merged engine, then a notification on the channel
attached to the matching rule, delivered by the sweeper as a signed webhook."""

from __future__ import annotations

import hashlib
import hmac
import json

import httpx
import respx
from sqlalchemy import select, update

from app.models import Alert, AlertRule, Notification
from app.outputs import delivery
from tests.helpers.alerting_factories import emit_and_dispatch, make_rule, vuln_match_payload
from tests.helpers.factories import make_asset
from tests.helpers.outputs_factories import HMAC_KEY, fake_dns, make_output_channel

HOOK_URL = "https://soar.example.com/hooks/sentinel"
KEV = {"field": "cve.kev", "op": "eq", "value": True}


@respx.mock
async def test_outbox_event_to_alert_to_signed_webhook(session, sessionmaker, fake_redis, monkeypatch):
    fake_dns(monkeypatch)
    await session.execute(update(AlertRule).values(enabled=False))  # only the rule below may fire
    asset = await make_asset(session, type="hostname", value="vpn.example.com", criticality=5, internet_facing=True)
    attached = await make_output_channel(session, type="webhook", secret=HMAC_KEY, min_severity="high")
    unattached = await make_output_channel(session, type="webhook", secret=HMAC_KEY)
    rule = await make_rule(session, conditions=KEV, channel_ids=[attached.id])
    await session.commit()
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(200))

    await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))

    alert = (await session.execute(select(Alert))).scalar_one()
    assert (alert.rule_id, alert.severity) == (rule.id, "critical")
    (notification,) = (await session.execute(select(Notification))).scalars().all()
    assert (notification.alert_id, notification.channel_id, notification.status) == (alert.id, attached.id, "pending")
    assert unattached.id != notification.channel_id
    assert not route.called  # delivery is asynchronous: the sweeper is the primary path

    assert await delivery.sweep() == {"sent": 1}

    request = route.calls.last.request
    ts = request.headers["X-Sentinel-Timestamp"]
    expected = hmac.new(HMAC_KEY.encode(), f"{ts}.".encode() + request.content, hashlib.sha256).hexdigest()
    assert request.headers["X-Sentinel-Signature"] == f"sha256={expected}"
    payload = json.loads(request.content)
    assert payload["id"] == str(alert.id) and payload["event_type"] == "vuln.asset_match"
    assert payload["title"] == "CVE-2024-3400 (CVSS 10.0, CISA KEV) affects vpn.example.com"
    assert (payload["severity"], payload["risk_score"], payload["asset"]) == ("critical", 100, "vpn.example.com")
    assert "T1190" in payload["attack_techniques"]
    assert payload["url"] == f"http://testserver/alerts/{alert.id}"

    await session.refresh(notification)
    assert (notification.status, notification.attempts) == ("sent", 1)
    assert await delivery.sweep() == {}
    assert route.call_count == 1

    detail = await session.scalar(select(Notification.status).where(Notification.channel_id == unattached.id))
    assert detail is None
