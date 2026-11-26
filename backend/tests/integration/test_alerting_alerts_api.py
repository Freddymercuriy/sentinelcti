"""/api/v1/alerts: list (filters + keyset), stats, detail (notifications + timeline) and mutations."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from app.models import AuditLog
from tests.helpers.alerting_factories import make_channel, make_notification, make_rule, seed_attack_catalogue
from tests.helpers.factories import make_alert, make_asset

NOW = dt.datetime.now(dt.UTC)


async def seed_alerts(session):
    asset = await make_asset(session, value="fw01.example.com", type="hostname", criticality=5)
    rule = await make_rule(session, name="KEV on asset (test)")
    a1 = await make_alert(
        session,
        title="CVE-2024-3400 affects fw01.example.com",
        severity="critical",
        risk_score=100,
        event_type="vuln.asset_match",
        asset_id=asset.id,
        asset_criticality=5,
        rule_id=rule.id,
        attack_techniques=["T1190"],
        created_at=NOW - dt.timedelta(hours=1),
    )
    a2 = await make_alert(
        session,
        title="Threat intelligence hit: ipv4 203.0.113.45",
        severity="high",
        risk_score=85,
        event_type="ioc.asset_match",
        status="acknowledged",
        attack_techniques=["T1071"],
        created_at=NOW - dt.timedelta(hours=2),
        entity_type="ioc",
        entity_id=str(uuid.uuid4()),
    )
    a3 = await make_alert(
        session,
        title="Feed nvd failing",
        severity="low",
        risk_score=30,
        event_type="feed.failed",
        status="resolved",
        created_at=NOW - dt.timedelta(days=3),
        entity_type="feed_run",
        entity_id="r1",
    )
    a4 = await make_alert(
        session,
        title="New CISA KEV entry: CVE-2023-4966",
        severity="high",
        risk_score=80,
        event_type="vuln.kev_added",
        attack_techniques=["T1190", "T1133"],
        created_at=NOW - dt.timedelta(days=10),
        entity_id="CVE-2023-4966",
    )
    await session.commit()
    return {"asset": asset, "rule": rule, "alerts": [a1, a2, a3, a4]}


def ids(response):
    return [item["id"] for item in response.json()["items"]]


# --------------------------------------------------------------------------- list


async def test_list_is_sorted_newest_first_with_summaries(session, make_client):
    data = await seed_alerts(session)
    c = await make_client("viewer")
    r = await c.get("/api/v1/alerts")
    assert r.status_code == 200
    a1, a2, a3, a4 = data["alerts"]
    assert ids(r) == [str(a.id) for a in (a1, a2, a3, a4)]
    first = r.json()["items"][0]
    assert first["rule"] == {"id": str(data["rule"].id), "name": "KEV on asset (test)"}
    assert first["asset"] == {"id": str(data["asset"].id), "value": "fw01.example.com", "criticality": 5}
    assert first["assignee"] is None
    assert set(first) == {
        "id",
        "title",
        "severity",
        "risk_score",
        "status",
        "event_type",
        "rule",
        "asset",
        "attack_techniques",
        "tags",
        "occurrences",
        "first_seen_at",
        "last_seen_at",
        "assignee",
        "created_at",
    }
    assert r.json()["next_cursor"] is None


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("status=new", [0, 3]),
        ("status=new&status=acknowledged", [0, 1, 3]),
        ("severity=high", [1, 3]),
        ("severity=high&severity=low", [1, 2, 3]),
        ("event_type=vuln.kev_added", [3]),
        ("technique=T1190", [0, 3]),
        ("q=cve-2024", [0]),
        ("q=%25", []),
        ("status=new&severity=critical", [0]),
    ],
)
async def test_list_filters(session, make_client, query, expected):
    data = await seed_alerts(session)
    c = await make_client("analyst")
    r = await c.get(f"/api/v1/alerts?{query}")
    assert r.status_code == 200, r.text
    assert ids(r) == [str(data["alerts"][i].id) for i in expected]


async def test_list_filters_by_asset_and_since(session, make_client):
    data = await seed_alerts(session)
    c = await make_client("analyst")
    r = await c.get(f"/api/v1/alerts?asset_id={data['asset'].id}")
    assert ids(r) == [str(data["alerts"][0].id)]
    since = (NOW - dt.timedelta(days=4)).isoformat()
    r = await c.get("/api/v1/alerts", params={"since": since})
    assert ids(r) == [str(a.id) for a in data["alerts"][:3]]


async def test_keyset_pagination(session, make_client):
    data = await seed_alerts(session)
    c = await make_client("analyst")
    first = await c.get("/api/v1/alerts?limit=3")
    assert len(first.json()["items"]) == 3
    cursor = first.json()["next_cursor"]
    assert cursor
    second = await c.get("/api/v1/alerts", params={"limit": 3, "cursor": cursor})
    assert ids(second) == [str(data["alerts"][3].id)]
    assert second.json()["next_cursor"] is None


@pytest.mark.parametrize(
    "query", ["status=open", "severity=urgent", "event_type=ioc.updated", "technique=TA0001", "limit=500", "cursor=%%%"]
)
async def test_list_rejects_bad_filters(session, make_client, query):
    c = await make_client("analyst")
    r = await c.get(f"/api/v1/alerts?{query}")
    assert r.status_code == 422


async def test_service_reader_can_read_but_anonymous_cannot(session, client, make_client):
    await seed_alerts(session)
    assert (await client.get("/api/v1/alerts")).status_code == 401
    reader = await make_client("service_reader")
    assert (await reader.get("/api/v1/alerts")).status_code == 200


# --------------------------------------------------------------------------- stats


async def test_stats(session, make_client):
    await seed_alerts(session)
    await seed_attack_catalogue(session)
    await session.commit()
    c = await make_client("viewer")
    r = await c.get("/api/v1/alerts/stats")
    assert r.status_code == 200
    body = r.json()
    assert body["open_by_severity"] == {"info": 0, "low": 0, "medium": 0, "high": 2, "critical": 1}
    assert body["new_24h"] == 2
    assert body["by_status"] == {
        "new": 2,
        "acknowledged": 1,
        "in_progress": 0,
        "resolved": 1,
        "false_positive": 0,
        "suppressed": 0,
    }
    assert body["top_techniques"] == [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "count": 2},
        {"id": "T1071", "name": "Application Layer Protocol", "count": 1},
        {"id": "T1133", "name": None, "count": 1},
    ]


# --------------------------------------------------------------------------- detail


async def test_detail_with_notifications_and_timeline(session, make_client):
    data = await seed_alerts(session)
    alert = data["alerts"][0]
    channel = await make_channel(session, name="SOC Slack", type="slack", config={})
    await make_notification(session, alert_id=alert.id, channel_id=channel.id, status="sent", attempts=1, sent_at=NOW)
    await session.commit()
    c = await make_client("analyst")
    assert (await c.post(f"/api/v1/alerts/{alert.id}/transition", json={"to": "acknowledged"})).status_code == 200

    r = await c.get(f"/api/v1/alerts/{alert.id}")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "acknowledged"
    for key in ("summary", "score_breakdown", "cvss_score", "entity_type", "entity_id", "evidence"):
        assert key in body
    assert body["entity_type"] == "vulnerability"
    (notification,) = body["notifications"]
    assert notification == {
        "channel_id": str(channel.id),
        "channel_name": "SOC Slack",
        "channel_type": "slack",
        "status": "sent",
        "attempts": 1,
        "sent_at": notification["sent_at"],
        "last_error": None,
    }
    (entry,) = body["timeline"]
    assert entry["action"] == "alert.transition"
    assert entry["actor_display"] == "Test Analyst"
    assert entry["outcome"] == "success"
    assert entry["details"]["to"] == "acknowledged"
    assert set(entry) == {"ts", "action", "actor_display", "outcome", "details"}


async def test_detail_404(session, make_client):
    c = await make_client("analyst")
    r = await c.get(f"/api/v1/alerts/{uuid.uuid4()}")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"


# --------------------------------------------------------------------------- mutations


async def test_transition_endpoint(session, make_client):
    data = await seed_alerts(session)
    alert = data["alerts"][0]
    c = await make_client("analyst")
    r = await c.post(f"/api/v1/alerts/{alert.id}/transition", json={"to": "resolved", "note": "patched to 11.1.2-h3"})
    assert r.status_code == 200
    assert r.json()["status"] == "resolved"
    r = await c.post(f"/api/v1/alerts/{alert.id}/transition", json={"to": "acknowledged"})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "invalid_transition"
    r = await c.post(f"/api/v1/alerts/{alert.id}/transition", json={"to": "closed"})
    assert r.status_code == 422
    r = await c.post(f"/api/v1/alerts/{alert.id}/transition", json={"to": "new", "note": "x" * 2001})
    assert r.status_code == 422
    r = await c.post(f"/api/v1/alerts/{uuid.uuid4()}/transition", json={"to": "resolved"})
    assert r.status_code == 404


async def test_viewer_cannot_change_alerts(session, make_client):
    data = await seed_alerts(session)
    c = await make_client("viewer")
    r = await c.post(f"/api/v1/alerts/{data['alerts'][0].id}/transition", json={"to": "resolved"})
    assert r.status_code == 403
    denied = (await session.execute(select(AuditLog).where(AuditLog.action == "authz.denied"))).scalars().all()
    assert len(denied) == 1


async def test_assign_endpoint(session, make_client):
    data = await seed_alerts(session)
    alert = data["alerts"][1]
    c = await make_client("analyst")
    r = await c.post(f"/api/v1/alerts/{alert.id}/assign", json={"assignee_id": str(c.login.user_id)})
    assert r.status_code == 200
    assert r.json()["assignee"] == {"id": str(c.login.user_id), "display_name": "Test Analyst"}
    r = await c.post(f"/api/v1/alerts/{alert.id}/assign", json={"assignee_id": None})
    assert r.json()["assignee"] is None
    r = await c.post(f"/api/v1/alerts/{alert.id}/assign", json={"assignee_id": str(uuid.uuid4())})
    assert r.status_code == 422
    assert r.json()["error"]["details"][0]["loc"] == ["body", "assignee_id"]
    r = await c.post(f"/api/v1/alerts/{alert.id}/assign", json={})
    assert r.status_code == 422


async def test_patch_endpoint(session, make_client):
    data = await seed_alerts(session)
    alert = data["alerts"][0]
    c = await make_client("analyst")
    r = await c.patch(
        f"/api/v1/alerts/{alert.id}", json={"tags": ["Pan-OS", "edge"], "attack_techniques": ["T1190", "T1059.004"]}
    )
    assert r.status_code == 200, r.text
    assert r.json()["tags"] == ["pan-os", "edge"]
    assert r.json()["attack_techniques"] == ["T1190", "T1059.004"]
    r = await c.patch(f"/api/v1/alerts/{alert.id}", json={"tags": ["bad tag"]})
    assert r.status_code == 422
    assert r.json()["error"]["details"][0]["loc"] == ["body", "tags", "0"]
    r = await c.patch(f"/api/v1/alerts/{alert.id}", json={"attack_techniques": ["T1"]})
    assert r.status_code == 422
    r = await c.patch(f"/api/v1/alerts/{alert.id}", json={"status": "resolved"})
    assert r.status_code == 422
    entries = (await session.execute(select(AuditLog).where(AuditLog.action == "alert.update"))).scalars().all()
    assert len(entries) == 1
