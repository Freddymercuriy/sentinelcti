"""/api/v1/exposures and /api/v1/breaches (docs/API.md "Module 2"): shapes, PII/sensitive rules, workflow, checks."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
import respx
from sqlalchemy import select

from app.exposure import tasks as exposure_tasks
from app.models import AuditLog, Exposure, ProcessingRecord
from tests.helpers.exposure_factories import (
    exposure_row,
    hibp_record,
    make_integration_secret,
    monitored_domain,
    seed_catalog,
)
from tests.helpers.factories import make_asset

NOW = dt.datetime.now(dt.UTC)
EXPOSURE_FIELDS = {
    "id",
    "email",
    "email_masked",
    "asset",
    "breach",
    "status",
    "severity",
    "risk_score",
    "first_detected_at",
    "assignee_id",
    "reset_provider",
    "reset_ref",
    "reset_requested_at",
    "reset_completed_at",
    "accepted_until",
    "closed_at",
}
BREACH_FIELDS = {
    "name",
    "title",
    "domain",
    "breach_date",
    "added_date",
    "pwn_count",
    "data_classes",
    "is_verified",
    "is_sensitive",
    "is_stealer_log",
    "description",
}
CHECK_BODY = {
    "lawful_basis": "legitimate_interests",
    "purpose": "Ad-hoc check after a phishing report",
    "lia_ref": "LIA-SENTINEL-001",
}


@pytest.fixture
def enqueued(monkeypatch):
    calls: list[tuple[uuid.UUID, uuid.UUID]] = []
    monkeypatch.setattr(
        exposure_tasks, "enqueue_check", lambda asset_id, record_id: calls.append((asset_id, record_id))
    )
    return calls


async def world(session):
    """corp.example.com with four exposures (one in the sensitive AshleyMadison breach) and an unmonitored domain."""
    asset = await monitored_domain(session)
    breaches = {b.name: b for b in await seed_catalog(session)}
    rows = {
        "jane": await exposure_row(
            session,
            asset=asset,
            breach=breaches["Adobe"],
            email="jane.doe@corp.example.com",
            severity="medium",
            first_detected_at=NOW - dt.timedelta(hours=1),
        ),
        "ops": await exposure_row(
            session,
            asset=asset,
            breach=breaches["Stratfor"],
            email="ops.team@corp.example.com",
            status="triaged",
            first_detected_at=NOW - dt.timedelta(hours=2),
        ),
        "hr": await exposure_row(
            session,
            asset=asset,
            breach=breaches["AshleyMadison"],
            email="hr.payroll@corp.example.com",
            first_detected_at=NOW - dt.timedelta(hours=3),
        ),
        "old": await exposure_row(
            session,
            asset=asset,
            breach=breaches["Gawker"],
            email="j.smith@corp.example.com",
            status="closed",
            severity="low",
            first_detected_at=NOW - dt.timedelta(days=20),
        ),
    }
    await session.commit()
    return asset, rows


async def audits(session, action: str) -> list[AuditLog]:
    stmt = select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
    return list((await session.execute(stmt)).scalars())


# --------------------------------------------------------------------------- list


async def test_list_returns_full_emails_to_pii_readers_and_audits_the_view(session, make_client):
    _, rows = await world(session)
    client = await make_client("analyst")

    response = await client.get("/api/v1/exposures")

    assert response.status_code == 200
    items = response.json()["items"]
    assert [i["id"] for i in items] == [str(rows[k].id) for k in ("jane", "ops", "hr", "old")]
    assert set(items[0]) == EXPOSURE_FIELDS
    assert set(items[0]["breach"]) == BREACH_FIELDS
    assert items[0]["email"] == "jane.doe@corp.example.com"
    assert items[0]["email_masked"] == "j***@corp.example.com"
    assert items[0]["asset"] == {"id": str(rows["jane"].asset_id), "value": "corp.example.com"}
    (view,) = await audits(session, "exposure.pii_view")
    assert view.details == {"ids": [i["id"] for i in items], "count": 4}
    assert view.actor_id == str(client.login.user_id)
    assert "@corp.example.com" not in str(view.details)


async def test_list_masks_emails_without_read_pii(session, make_client):
    await world(session)
    client = await make_client("viewer")

    items = (await client.get("/api/v1/exposures")).json()["items"]

    assert {i["email"] for i in items} == {i["email_masked"] for i in items}
    assert all("***" in i["email"] for i in items)
    assert await audits(session, "exposure.pii_view") == []


async def test_sensitive_breaches_are_restricted_without_read_sensitive(session, make_client):
    _, rows = await world(session)
    analyst, admin = await make_client("analyst"), await make_client("admin")

    as_analyst = {i["id"]: i for i in (await analyst.get("/api/v1/exposures")).json()["items"]}
    as_admin = {i["id"]: i for i in (await admin.get("/api/v1/exposures")).json()["items"]}

    hidden = as_analyst[str(rows["hr"].id)]["breach"]
    assert hidden == {
        "name": "restricted",
        "title": "Sensitive breach (restricted)",
        "domain": None,
        "breach_date": None,
        "added_date": None,
        "pwn_count": 0,
        "data_classes": [],
        "is_verified": False,
        "is_sensitive": True,
        "is_stealer_log": False,
        "description": None,
    }
    assert as_admin[str(rows["hr"].id)]["breach"]["name"] == "AshleyMadison"
    assert as_analyst[str(rows["jane"].id)]["breach"]["name"] == "Adobe"


async def test_descriptions_are_sanitized_html(session, make_client):
    await world(session)
    client = await make_client("viewer")

    items = (await client.get("/api/v1/exposures?breach=Adobe")).json()["items"]

    description = items[0]["breach"]["description"]
    assert 'rel="noopener noreferrer"' in description
    assert "target=" not in description


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("status=triaged", ["ops"]),
        ("severity=low", ["old"]),
        ("breach=Stratfor", ["ops"]),
        ("breach=AshleyMadison", []),
        ("breach=restricted", ["hr"]),
    ],
)
async def test_filters(session, make_client, query, expected):
    _, rows = await world(session)
    client = await make_client("analyst")

    items = (await client.get(f"/api/v1/exposures?{query}")).json()["items"]

    assert [i["id"] for i in items] == [str(rows[k].id) for k in expected]


async def test_filter_by_asset_and_breach_for_sensitive_readers(session, make_client):
    asset, rows = await world(session)
    other = await monitored_domain(session, value="other.example.com")
    await session.commit()
    admin = await make_client("admin")

    sensitive = (await admin.get("/api/v1/exposures?breach=AshleyMadison")).json()["items"]
    none = (await admin.get(f"/api/v1/exposures?asset_id={other.id}")).json()["items"]
    mine = (await admin.get(f"/api/v1/exposures?asset_id={asset.id}")).json()["items"]

    assert [i["id"] for i in sensitive] == [str(rows["hr"].id)]
    assert (none, len(mine)) == ([], 4)


async def test_keyset_pagination_on_first_detected_at(session, make_client):
    _, rows = await world(session)
    client = await make_client("viewer")

    first = (await client.get("/api/v1/exposures?limit=3")).json()
    second = (await client.get(f"/api/v1/exposures?limit=3&cursor={first['next_cursor']}")).json()

    assert [i["id"] for i in first["items"]] == [str(rows[k].id) for k in ("jane", "ops", "hr")]
    assert [i["id"] for i in second["items"]] == [str(rows["old"].id)]
    assert second["next_cursor"] is None


async def test_list_rejects_unknown_filter_values(session, make_client):
    client = await make_client("viewer")

    assert (await client.get("/api/v1/exposures?status=open")).status_code == 422
    assert (await client.get("/api/v1/exposures?severity=urgent")).status_code == 422


async def test_service_reader_cannot_read_exposures(session, make_client):
    client = await make_client("service_reader")

    assert (await client.get("/api/v1/exposures")).status_code == 403


# --------------------------------------------------------------------------- stats, domains


async def test_stats(session, make_client):
    await world(session)
    client = await make_client("analyst")

    body = (await client.get("/api/v1/exposures/stats")).json()

    assert set(body) == {"open", "new_7d", "by_status", "by_severity", "top_breaches"}
    assert (body["open"], body["new_7d"]) == (3, 3)
    assert body["by_status"]["closed"] == 1
    assert {b["name"] for b in body["top_breaches"]} == {"Adobe", "Stratfor", "Gawker", "restricted"}


async def test_domains_lists_monitored_domains_with_their_last_check(session, make_client):
    asset = await monitored_domain(session)
    await make_asset(session, type="domain", value="unmonitored.example.com")
    quiet = await monitored_domain(session, value="quiet.example.com")
    old = await hibp_record(session, asset, outcome="failed", started_at=NOW - dt.timedelta(days=2))
    old.finished_at = NOW - dt.timedelta(days=2)
    latest = await hibp_record(session, asset, outcome="success", started_at=NOW - dt.timedelta(hours=5))
    latest.finished_at = NOW - dt.timedelta(hours=4)
    breaches = {b.name: b for b in await seed_catalog(session)}
    for status, name in [("new", "Adobe"), ("triaged", "Gawker"), ("reset_requested", "Stratfor"), ("closed", "Zoosk")]:
        await exposure_row(session, asset=asset, breach=breaches[name], status=status, record=old)
    await session.commit()
    client = await make_client("viewer")

    body = (await client.get("/api/v1/exposures/domains")).json()

    assert body == [
        {
            "asset_id": str(asset.id),
            "domain": "corp.example.com",
            "verified": True,
            "monitor_hibp": True,
            "last_checked_at": latest.finished_at.isoformat().replace("+00:00", "Z"),
            "last_outcome": "success",
            "open_exposures": 3,
        },
        {
            "asset_id": str(quiet.id),
            "domain": "quiet.example.com",
            "verified": True,
            "monitor_hibp": True,
            "last_checked_at": None,
            "last_outcome": None,
            "open_exposures": 0,
        },
    ]


# --------------------------------------------------------------------------- manual check


async def test_check_opens_a_user_record_commits_and_enqueues(session, make_client, enqueued):
    asset = await monitored_domain(session)
    await session.commit()
    client = await make_client("analyst")

    response = await client.post("/api/v1/exposures/check", json={"asset_id": str(asset.id), **CHECK_BODY})

    assert response.status_code == 202
    body = response.json()
    assert body["queued"] is True
    record = await session.get(ProcessingRecord, uuid.UUID(body["processing_record_id"]))
    assert (record.check_type, record.subject_type, record.subject_ref) == (
        "hibp_domain_search",
        "asset",
        str(asset.id),
    )
    assert (record.performed_by, record.performed_by_system, record.outcome) == (client.login.user_id, None, "running")
    assert (record.lawful_basis, record.lia_ref, record.purpose) == (
        "legitimate_interests",
        "LIA-SENTINEL-001",
        CHECK_BODY["purpose"],
    )
    assert enqueued == [(asset.id, record.id)]
    (row,) = await audits(session, "exposure.check_requested")
    assert (row.target_type, row.target_id) == ("asset", str(asset.id))
    assert row.details["processing_record_id"] == str(record.id)


@pytest.mark.parametrize(
    "body",
    [
        {"lawful_basis": "legitimate_interests", "purpose": "Ad-hoc check after a phishing report"},
        {"lawful_basis": "consent", "purpose": "Ad-hoc check after a phishing report"},
        {"lawful_basis": "because", "purpose": "Ad-hoc check after a phishing report"},
        {**CHECK_BODY, "purpose": "short"},
        {**CHECK_BODY, "email": "jane.doe@corp.example.com"},
    ],
    ids=["missing-lia", "missing-consent", "bad-basis", "short-purpose", "extra-field"],
)
async def test_check_requires_a_valid_lawful_basis(session, make_client, enqueued, body):
    asset = await monitored_domain(session)
    await session.commit()
    client = await make_client("analyst")

    response = await client.post("/api/v1/exposures/check", json={"asset_id": str(asset.id), **body})

    assert response.status_code == 422
    assert enqueued == []
    assert (await session.execute(select(ProcessingRecord))).first() is None


@pytest.mark.parametrize(
    "asset_kw",
    [
        {"type": "domain", "value": "unmonitored.example.com"},
        {"type": "domain", "value": "unverified.example.com", "verified": False},
        {"type": "hostname", "value": "vpn.corp.example.com"},
    ],
)
async def test_check_refuses_assets_that_are_not_monitored_domains(session, make_client, enqueued, asset_kw):
    asset = await make_asset(session, **asset_kw)
    await session.commit()
    client = await make_client("analyst")

    response = await client.post("/api/v1/exposures/check", json={"asset_id": str(asset.id), **CHECK_BODY})

    assert (response.status_code, response.json()["error"]["code"]) == (422, "not_monitorable")
    assert enqueued == []
    assert (await session.execute(select(ProcessingRecord))).first() is None


async def test_check_unknown_asset_and_running_check(session, make_client, enqueued):
    asset = await monitored_domain(session)
    await session.commit()
    client = await make_client("analyst")
    unknown = await client.post("/api/v1/exposures/check", json={"asset_id": str(uuid.uuid4()), **CHECK_BODY})
    first = await client.post("/api/v1/exposures/check", json={"asset_id": str(asset.id), **CHECK_BODY})

    again = await client.post("/api/v1/exposures/check", json={"asset_id": str(asset.id), **CHECK_BODY})

    assert unknown.status_code == 404
    assert first.status_code == 202
    assert (again.status_code, again.json()["error"]["code"]) == (409, "check_in_progress")
    assert len(enqueued) == 1


async def test_check_closes_the_record_when_the_queue_is_down(session, make_client, monkeypatch):
    def broken(asset_id, record_id):
        raise OSError("broker unreachable")

    monkeypatch.setattr(exposure_tasks, "enqueue_check", broken)
    asset = await monitored_domain(session)
    await session.commit()
    client = await make_client("analyst")

    response = await client.post("/api/v1/exposures/check", json={"asset_id": str(asset.id), **CHECK_BODY})

    assert response.status_code == 503
    (record,) = (await session.execute(select(ProcessingRecord))).scalars()
    assert (record.outcome, record.result_summary) == ("failed", {"error": "enqueue_failed"})


async def test_viewer_cannot_request_checks(session, make_client, enqueued):
    asset = await monitored_domain(session)
    await session.commit()
    client = await make_client("viewer")

    response = await client.post("/api/v1/exposures/check", json={"asset_id": str(asset.id), **CHECK_BODY})

    assert response.status_code == 403


# --------------------------------------------------------------------------- detail and workflow


async def test_detail_has_score_breakdown_and_timeline(session, make_client):
    _, rows = await world(session)
    analyst = await make_client("analyst")
    exposure_id = rows["jane"].id
    await analyst.post(f"/api/v1/exposures/{exposure_id}/transition", json={"to": "triaged", "note": "looking"})

    body = (await analyst.get(f"/api/v1/exposures/{exposure_id}")).json()

    assert set(body) == EXPOSURE_FIELDS | {"score_breakdown", "timeline"}
    assert body["score_breakdown"]["base"] == 75
    assert body["status"] == "triaged"
    transition = next(t for t in body["timeline"] if t["action"] == "exposure.transition")
    assert transition["details"]["to"] == "triaged"
    assert transition["actor_display"]
    assert set(transition) == {"ts", "action", "actor_display", "outcome", "details"}


async def test_detail_unknown_id(session, make_client):
    client = await make_client("viewer")

    assert (await client.get(f"/api/v1/exposures/{uuid.uuid4()}")).status_code == 404


async def test_transition_rules_over_http(session, make_client):
    _, rows = await world(session)
    analyst, admin = await make_client("analyst"), await make_client("admin")
    until = (NOW + dt.timedelta(days=30)).isoformat()
    url = f"/api/v1/exposures/{rows['ops'].id}/transition"

    denied = await analyst.post(url, json={"to": "accepted_risk", "accepted_until": until})
    conflict = await analyst.post(url, json={"to": "closed"})
    accepted = await admin.post(url, json={"to": "accepted_risk", "accepted_until": until, "note": "vendor account"})

    assert denied.status_code == 403
    assert (conflict.status_code, conflict.json()["error"]["code"]) == (409, "invalid_transition")
    assert accepted.status_code == 200
    assert accepted.json()["status"] == "accepted_risk"
    viewer = await make_client("viewer")
    assert (await viewer.post(url, json={"to": "triaged"})).status_code == 403


async def test_manual_reset_and_completion_over_http(session, make_client):
    _, rows = await world(session)
    analyst = await make_client("analyst")
    exposure_id = rows["ops"].id

    requested = await analyst.post(f"/api/v1/exposures/{exposure_id}/reset", json={"provider": "manual"})
    completed = await analyst.post(f"/api/v1/exposures/{exposure_id}/reset/complete", json={"note": "done"})

    assert requested.status_code == 200
    assert (requested.json()["status"], requested.json()["reset_provider"]) == ("reset_requested", "manual")
    assert completed.status_code == 200
    assert completed.json()["status"] == "reset_completed"
    assert completed.json()["reset_completed_at"] is not None


async def test_reset_provider_failure_is_a_generic_502_and_keeps_the_audit(session, make_client, monkeypatch):
    from app.core import ssrf

    async def resolve(host):
        return ["93.184.215.14"]

    monkeypatch.setattr(ssrf, "system_resolve", resolve)
    _, rows = await world(session)
    await make_integration_secret(
        session,
        "keycloak_admin",
        "kc-secret",
        config={"base_url": "https://sso.corp.example.com", "realm": "corp", "client_id": "sentinel-reset"},
    )
    await session.commit()
    analyst = await make_client("analyst")

    with respx.mock(assert_all_called=False) as router:
        router.post("https://sso.corp.example.com/realms/corp/protocol/openid-connect/token").respond(
            401, json={"error": "unauthorized_client"}
        )
        response = await analyst.post(f"/api/v1/exposures/{rows['ops'].id}/reset", json={"provider": "keycloak"})

    assert response.status_code == 502
    assert response.json()["error"]["code"] == "reset_failed"
    assert "kc-secret" not in response.text and "sso.corp" not in response.text
    stored = await session.get(Exposure, rows["ops"].id, populate_existing=True)
    assert stored.status == "triaged"
    (row,) = await audits(session, "exposure.reset_requested")
    assert (row.outcome, row.details["error"]) == ("error", "provider_error")


async def test_reset_rejects_unknown_providers(session, make_client):
    _, rows = await world(session)
    analyst = await make_client("analyst")

    response = await analyst.post(f"/api/v1/exposures/{rows['ops'].id}/reset", json={"provider": "okta"})

    assert response.status_code == 422


async def test_bulk_reset_is_admin_only_with_per_id_results(session, make_client):
    _, rows = await world(session)
    admin, analyst = await make_client("admin"), await make_client("analyst")
    missing = uuid.uuid4()
    body = {"ids": [str(rows["ops"].id), str(rows["jane"].id), str(missing)], "provider": "manual", "reason": "drill"}

    assert (await analyst.post("/api/v1/exposures/bulk-reset", json=body)).status_code == 403
    response = await admin.post("/api/v1/exposures/bulk-reset", json=body)

    assert response.status_code == 200
    assert response.json() == {
        "requested": [str(rows["ops"].id)],
        "failed": [
            {"id": str(rows["jane"].id), "error": "invalid_transition"},
            {"id": str(missing), "error": "not_found"},
        ],
    }
    assert (await session.get(Exposure, rows["ops"].id, populate_existing=True)).status == "reset_requested"
    (row,) = await audits(session, "exposure.bulk_reset")
    assert row.details == {"provider": "manual", "requested": 1, "failed": 1 + 1, "reason": "drill"}


async def test_bulk_reset_validates_ids(session, make_client):
    admin = await make_client("admin")
    same = str(uuid.uuid4())

    duplicate = await admin.post(
        "/api/v1/exposures/bulk-reset", json={"ids": [same, same], "provider": "manual", "reason": "x" * 5}
    )
    empty = await admin.post("/api/v1/exposures/bulk-reset", json={"ids": [], "provider": "manual", "reason": "drill"})

    assert (duplicate.status_code, empty.status_code) == (422, 422)


# --------------------------------------------------------------------------- breaches


async def test_breaches_catalogue_search(session, make_client):
    await seed_catalog(session)
    await session.commit()
    viewer, admin = await make_client("viewer"), await make_client("admin")

    listed = (await viewer.get("/api/v1/breaches")).json()
    searched = (await viewer.get("/api/v1/breaches?q=stealer")).json()
    limited = (await viewer.get("/api/v1/breaches?limit=2")).json()
    sensitive = (await admin.get("/api/v1/breaches?q=ashley")).json()

    assert set(listed[0]) == BREACH_FIELDS
    assert {b["name"] for b in listed} == {"Adobe", "AlienStealerLogs", "Gawker", "OnlinerSpambot", "Stratfor"}
    assert [b["name"] for b in searched] == ["AlienStealerLogs"]
    assert len(limited) == 2
    assert [b["name"] for b in sensitive] == ["AshleyMadison"]
    adobe = next(b for b in listed if b["name"] == "Adobe")
    assert 'rel="noopener noreferrer"' in adobe["description"]
    assert (await viewer.get("/api/v1/breaches?limit=500")).status_code == 422
