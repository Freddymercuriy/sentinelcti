"""/api/v1/rules: CRUD with optimistic locking, schema, dry-run test; validation errors carry paths."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select

from app.alerting import notify
from app.models import Alert, AlertRule, AuditLog, EventOutbox
from tests.helpers.alerting_factories import emit_and_dispatch, make_channel, vuln_match_payload
from tests.helpers.factories import make_alert, make_asset

RULE = {
    "name": "PAN-OS KEV on internet-facing prod assets",
    "description": "KEV-listed Palo Alto vulnerabilities on exposed production assets",
    "enabled": True,
    "event_type": "vuln.asset_match",
    "conditions": {
        "all": [
            {"field": "cve.kev", "op": "eq", "value": True},
            {"field": "cve.vendor", "op": "contains", "value": "paloaltonetworks"},
            {"field": "asset.internet_facing", "op": "eq", "value": True},
            {"not": {"field": "asset.environment", "op": "in", "value": ["dev", "staging"]}},
        ]
    },
    "severity_floor": "high",
    "severity_override": None,
    "attack_techniques": ["T1190"],
    "channel_ids": [],
    "dedup_window_seconds": 43200,
}


async def count(session, model) -> int:
    return int(await session.scalar(select(func.count()).select_from(model)))


# --------------------------------------------------------------------------- read


async def test_list_and_permissions(session, make_client):
    viewer = await make_client("viewer")
    r = await viewer.get("/api/v1/rules")
    assert r.status_code == 200
    names = [rule["name"] for rule in r.json()]
    assert names == sorted(names)
    assert "New CISA KEV entry" in names
    first = r.json()[0]
    assert set(first) == {*RULE, "id", "version", "created_at", "updated_at"}
    reader = await make_client("service_reader")
    assert (await reader.get("/api/v1/rules")).status_code == 403
    assert (await viewer.post("/api/v1/rules", json=RULE)).status_code == 403


async def test_schema(session, make_client):
    c = await make_client("viewer")
    r = await c.get("/api/v1/rules/schema")
    assert r.status_code == 200
    body = r.json()
    assert {e["id"] for e in body["event_types"]} >= {"vuln.asset_match", "feed.failed"}
    assert {"name": "cve.kev", "type": "boolean", "label": "Listed in CISA KEV"} in body["fields"]["vuln.asset_match"]
    assert body["operators"]["number"] == ["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "exists"]
    # RG-02e: feed.failed covers regional sources too, so the source key is free text (no enum of built-in keys)
    assert {"name": "feed.source_key", "type": "string", "label": "Feed source key"} in body["fields"]["feed.failed"]


async def test_feed_failed_rule_can_target_a_regional_source_key(session, make_client):
    c = await make_client("analyst")
    conditions = {
        "all": [
            {"field": "feed.source_key", "op": "in", "value": ["uz_cert_news", "kz_telegram_watch"]},
            {"field": "feed.consecutive_failures", "op": "gte", "value": 2},
        ]
    }
    r = await c.post(
        "/api/v1/rules",
        json={"name": "Regional sources failing", "event_type": "feed.failed", "conditions": conditions},
    )
    assert r.status_code == 201, r.text
    assert r.json()["conditions"] == conditions


# --------------------------------------------------------------------------- create


async def test_create_rule(session, make_client):
    c = await make_client("analyst")
    channel = await make_channel(session)
    await session.commit()
    r = await c.post("/api/v1/rules", json={**RULE, "channel_ids": [str(channel.id)]})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["version"] == 1
    assert body["channel_ids"] == [str(channel.id)]
    assert body["conditions"] == RULE["conditions"]
    rule = await session.get(AlertRule, uuid.UUID(body["id"]))
    assert (rule.created_by, rule.updated_by) == (c.login.user_id, c.login.user_id)
    entry = (await session.execute(select(AuditLog).where(AuditLog.action == "rule.create"))).scalar_one()
    assert (entry.target_type, entry.target_id) == ("rule", body["id"])
    assert entry.details["name"] == RULE["name"]
    assert entry.details["channel_ids"] == [str(channel.id)]


async def test_minimal_rule_uses_defaults(session, make_client):
    c = await make_client("analyst")
    r = await c.post("/api/v1/rules", json={"name": "Every new KEV", "event_type": "vuln.kev_added"})
    assert r.status_code == 201
    body = r.json()
    assert (body["enabled"], body["conditions"], body["dedup_window_seconds"]) == (True, {}, 86400)


async def test_condition_errors_are_reported_with_paths(session, make_client):
    c = await make_client("analyst")
    bad = {
        **RULE,
        "conditions": {
            "all": [
                {"field": "ioc.confidence", "op": "gte", "value": 50},
                {"field": "cve.cvss", "op": "gte", "value": "high"},
            ]
        },
    }
    r = await c.post("/api/v1/rules", json=bad)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"
    details = r.json()["error"]["details"]
    assert [(d["loc"], d["type"], d["path"]) for d in details] == [
        (["body", "conditions", "all", "0", "field"], "unknown_field", "$.all[0].field"),
        (["body", "conditions", "all", "1", "value"], "type_mismatch", "$.all[1].value"),
    ]
    assert await count(session, AlertRule) == 6


@pytest.mark.parametrize(
    ("patch", "loc"),
    [
        ({"channel_ids": [str(uuid.uuid4())]}, ["body", "channel_ids", "0"]),
        ({"attack_techniques": ["T1190", "TA0001"]}, ["body", "attack_techniques", "1"]),
        ({"event_type": "ioc.updated"}, ["body", "event_type"]),
        ({"severity_floor": "urgent"}, ["body", "severity_floor"]),
        ({"dedup_window_seconds": 2592001}, ["body", "dedup_window_seconds"]),
        ({"name": ""}, ["body", "name"]),
        ({"owner": "me"}, ["body", "owner"]),
    ],
)
async def test_other_validation_errors(session, make_client, patch, loc):
    c = await make_client("analyst")
    r = await c.post("/api/v1/rules", json={**RULE, **patch})
    assert r.status_code == 422, r.text
    assert loc in [d["loc"] for d in r.json()["error"]["details"]]


async def test_duplicate_name_is_a_conflict(session, make_client):
    c = await make_client("analyst")
    r = await c.post("/api/v1/rules", json={**RULE, "name": "New CISA KEV entry"})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "conflict"


# --------------------------------------------------------------------------- read one / update / delete


async def test_get_update_with_version_and_delete(session, make_client):
    c = await make_client("analyst")
    rule_id = (await c.post("/api/v1/rules", json=RULE)).json()["id"]
    r = await c.get(f"/api/v1/rules/{rule_id}")
    assert (r.status_code, r.json()["name"]) == (200, RULE["name"])

    r = await c.put(
        f"/api/v1/rules/{rule_id}", json={**RULE, "enabled": False, "dedup_window_seconds": 3600, "version": 1}
    )
    assert r.status_code == 200, r.text
    assert (r.json()["version"], r.json()["enabled"]) == (2, False)
    entry = (await session.execute(select(AuditLog).where(AuditLog.action == "rule.update"))).scalar_one()
    assert entry.details == {
        "version": 2,
        "changes": {"enabled": {"from": True, "to": False}, "dedup_window_seconds": {"from": 43200, "to": 3600}},
    }

    stale = await c.put(f"/api/v1/rules/{rule_id}", json={**RULE, "version": 1})
    assert stale.status_code == 409
    assert stale.json()["error"]["details"] == {"current_version": 2}
    missing_version = await c.put(f"/api/v1/rules/{rule_id}", json=RULE)
    assert missing_version.status_code == 422

    assert (await c.delete(f"/api/v1/rules/{rule_id}")).status_code == 204
    assert (await c.get(f"/api/v1/rules/{rule_id}")).status_code == 404
    assert (await c.delete(f"/api/v1/rules/{rule_id}")).status_code == 404
    deleted = (await session.execute(select(AuditLog).where(AuditLog.action == "rule.delete"))).scalar_one()
    assert deleted.details["name"] == RULE["name"]


async def test_update_validates_and_rejects_renaming_onto_another_rule(session, make_client):
    c = await make_client("analyst")
    rule_id = (await c.post("/api/v1/rules", json=RULE)).json()["id"]
    bad = {**RULE, "conditions": {"any": []}, "version": 1}
    r = await c.put(f"/api/v1/rules/{rule_id}", json=bad)
    assert r.status_code == 422
    assert r.json()["error"]["details"][0]["loc"] == ["body", "conditions", "any"]
    r = await c.put(f"/api/v1/rules/{rule_id}", json={**RULE, "name": "New CISA KEV entry", "version": 1})
    assert r.status_code == 409
    assert (await c.put(f"/api/v1/rules/{uuid.uuid4()}", json={**RULE, "version": 1})).status_code == 404


async def test_deleting_a_rule_keeps_its_alerts(session, make_client):
    c = await make_client("analyst")
    rule_id = (await c.post("/api/v1/rules", json=RULE)).json()["id"]
    alert = await make_alert(session, rule_id=uuid.UUID(rule_id))
    await session.commit()
    assert (await c.delete(f"/api/v1/rules/{rule_id}")).status_code == 204
    await session.refresh(alert)
    assert alert.rule_id is None


# --------------------------------------------------------------------------- dry run


async def test_dry_run_matches_scores_and_writes_nothing(session, make_client):
    asset = await make_asset(session, type="hostname", value="gp.example.com", criticality=5, internet_facing=True)
    await session.commit()
    c = await make_client("analyst")
    before = [await count(session, m) for m in (AlertRule, Alert, AuditLog, EventOutbox)]
    body = {
        "rule": RULE,
        "event": {"event_type": "vuln.asset_match", "payload": vuln_match_payload(asset.id), "asset_id": str(asset.id)},
    }
    r = await c.post("/api/v1/rules/test", json=body)
    assert r.status_code == 200, r.text
    result = r.json()
    assert (result["matched"], result["risk_score"], result["severity"]) == (True, 100, "critical")
    assert len(result["reasons"]) == 4
    assert all("not matched" not in reason for reason in result["reasons"][:3])
    assert [await count(session, m) for m in (AlertRule, Alert, AuditLog, EventOutbox)] == before


async def test_dry_run_reports_non_matches_and_severity_adjustments(session, make_client):
    c = await make_client("analyst")
    rule = {**RULE, "conditions": {"field": "cve.cvss", "op": "gte", "value": 9.5}, "severity_override": "low"}
    payload = vuln_match_payload(uuid.uuid4(), cvss_score=7.5, kev=False, kev_ransomware=None)
    r = await c.post(
        "/api/v1/rules/test", json={"rule": rule, "event": {"event_type": "vuln.asset_match", "payload": payload}}
    )
    assert r.status_code == 200
    assert r.json() == {
        "matched": False,
        "risk_score": 68,
        "severity": "low",
        "reasons": ["cve.cvss gte 9.5: not matched (actual: 7.5)"],
    }


async def test_dry_run_event_type_mismatch_and_errors(session, make_client):
    c = await make_client("analyst")
    r = await c.post(
        "/api/v1/rules/test", json={"rule": RULE, "event": {"event_type": "vuln.kev_added", "payload": {}}}
    )
    assert r.status_code == 200
    assert r.json()["matched"] is False
    assert "vuln.asset_match" in r.json()["reasons"][0]
    bad_rule = {**RULE, "conditions": {"field": "nope", "op": "eq", "value": 1}}
    r = await c.post(
        "/api/v1/rules/test", json={"rule": bad_rule, "event": {"event_type": "vuln.asset_match", "payload": {}}}
    )
    assert r.status_code == 422
    assert r.json()["error"]["details"][0]["loc"] == ["body", "rule", "conditions", "field"]
    r = await c.post(
        "/api/v1/rules/test",
        json={"rule": RULE, "event": {"event_type": "vuln.asset_match", "payload": {}, "asset_id": str(uuid.uuid4())}},
    )
    assert r.status_code == 422
    assert r.json()["error"]["details"][0]["loc"] == ["body", "event", "asset_id"]


async def test_rule_created_through_the_api_drives_the_engine(session, sessionmaker, make_client, monkeypatch):
    async def no_channels(session, alert, rule):
        return []

    monkeypatch.setattr(notify, "enqueue_for_alert", no_channels)
    c = await make_client("analyst")
    rule_id = (await c.post("/api/v1/rules", json=RULE)).json()["id"]
    asset = await make_asset(session, type="hostname", value="gp.example.com", criticality=4, internet_facing=True)
    await session.commit()
    await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    rows = (await session.execute(select(Alert.rule_id))).scalars().all()
    assert uuid.UUID(rule_id) in rows
