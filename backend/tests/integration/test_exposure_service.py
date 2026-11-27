"""check_domain: HIBP domain search -> encrypted, scored exposures + exposure.detected, with lawful-basis records."""

from __future__ import annotations

import json

import pytest
import respx
from sqlalchemy import select

from app.core import crypto, events
from app.exposure import service
from app.models import EventOutbox, Exposure, ProcessingRecord
from tests.helpers.exposure_factories import (
    DOMAIN,
    HIBP,
    hibp_key,
    hibp_record,
    load_fixture,
    monitored_domain,
    seed_catalog,
)

DETECTED_KEYS = {
    "exposure_id",
    "asset_id",
    "breach_name",
    "data_classes",
    "is_sensitive",
    "is_verified",
    "is_stealer_log",
    "breach_added_days_ago",
    "email_masked",
    "risk_score",
    "severity",
}


@pytest.fixture
def published(monkeypatch):
    sent: list[tuple[str, dict]] = []

    async def record(event_type, data):
        sent.append((event_type, data))

    monkeypatch.setattr(events, "publish_realtime", record)
    return sent


@pytest.fixture
def domain_search():
    with respx.mock(assert_all_called=False) as router:
        route = router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(
            200, json=load_fixture("hibp_breacheddomain.json")
        )
        yield route


async def ready(session, **asset_kw):
    """Monitored domain + key + full catalogue + an open processing record (committed)."""
    asset = await monitored_domain(session, **asset_kw)
    await hibp_key(session)
    await seed_catalog(session)
    record = await hibp_record(session, asset)
    await session.commit()
    return asset, record


async def exposures(session) -> list[Exposure]:
    stmt = select(Exposure).order_by(Exposure.email_masked, Exposure.breach_name)
    return list((await session.execute(stmt.execution_options(populate_existing=True))).scalars())


async def detected_events(session) -> list[EventOutbox]:
    stmt = select(EventOutbox).where(EventOutbox.event_type == "exposure.detected").order_by(EventOutbox.id)
    return list((await session.execute(stmt)).scalars())


async def test_new_pairs_become_encrypted_scored_exposures(session, domain_search, published):
    asset, record = await ready(session)

    result = await service.check_domain(session, asset.id, record)

    rows = await exposures(session)
    pairs = sorted(
        [(await crypto.decrypt_pii(r.email_ciphertext, context="exposure.email"), r.breach_name) for r in rows]
    )
    assert pairs == [
        ("hr.payroll@corp.example.com", "AshleyMadison"),
        ("j.smith@corp.example.com", "AlienStealerLogs"),
        ("jane.doe@corp.example.com", "Adobe"),
        ("jane.doe@corp.example.com", "Gawker"),
        ("ops.team@corp.example.com", "Adobe"),
        ("ops.team@corp.example.com", "Stratfor"),
    ]
    jane = next(r for r in rows if r.breach_name == "Gawker")
    assert jane.email_masked == "j***@corp.example.com"
    assert jane.email_hmac == crypto.get_blind_index().compute("jane.doe@corp.example.com", domain="email")
    assert (jane.status, jane.detected_by_record_id, jane.asset_id) == ("new", record.id, asset.id)
    # Passwords -> base 75, criticality 3 -> x0.9 = 67.5 -> 68 (medium); stealer log 85 x 0.9 -> 77 (high).
    assert (jane.risk_score, jane.severity) == (68, "medium")
    assert jane.score_breakdown["base"] == 75
    stealer = next(r for r in rows if r.breach_name == "AlienStealerLogs")
    assert (stealer.risk_score, stealer.severity) == (77, "high")
    assert [r.sensitive for r in rows if r.breach_name == "AshleyMadison"] == [True]
    assert result.new_exposures == 6


async def test_records_counts_only_and_skips_spam_and_fabricated_breaches(session, domain_search, published):
    asset, record = await ready(session)

    await service.check_domain(session, asset.id, record)

    stored = await session.get(ProcessingRecord, record.id, populate_existing=True)
    assert stored.outcome == "success"
    assert stored.finished_at is not None
    assert stored.result_summary == {
        "aliases_seen": 6,
        "breaches_seen": 7,
        "new_exposures": 6,
        "unchanged": 0,
        "skipped": 2,
        "unresolved": 0,
        "invalid_aliases": 0,
    }
    assert "@" not in json.dumps(stored.result_summary)


async def test_each_new_exposure_emits_detected_with_masked_email_only(session, domain_search, published):
    asset, record = await ready(session)

    await service.check_domain(session, asset.id, record)

    rows = {str(r.id): r for r in await exposures(session)}
    emitted = await detected_events(session)
    assert len(emitted) == 6
    for event in emitted:
        assert set(event.payload) == DETECTED_KEYS
        assert event.entity_type == "exposure"
        assert event.entity_id == event.payload["exposure_id"]
        assert "corp.example.com" in event.payload["email_masked"]
        assert "jane.doe" not in json.dumps(event.payload)
    adobe = next(
        e.payload for e in emitted if e.payload["breach_name"] == "Adobe" and e.payload["email_masked"][0] == "j"
    )
    row = rows[adobe["exposure_id"]]
    assert adobe == {
        "exposure_id": str(row.id),
        "asset_id": str(asset.id),
        "breach_name": "Adobe",
        "data_classes": ["Email addresses", "Password hints", "Passwords", "Usernames"],
        "is_sensitive": False,
        "is_verified": True,
        "is_stealer_log": False,
        "breach_added_days_ago": adobe["breach_added_days_ago"],
        "email_masked": "j***@corp.example.com",
        "risk_score": 68,
        "severity": "medium",
    }
    assert adobe["breach_added_days_ago"] > 4000  # HIBP added Adobe on 2013-12-04
    sent = sorted((event_type, data["id"], data["severity"]) for event_type, data in published)
    assert sent == sorted(("exposure.detected", rid, r.severity) for rid, r in rows.items())
    assert all(set(data) == {"id", "severity"} for _, data in published)


async def test_known_pairs_are_unchanged_on_the_next_run(session, domain_search, published):
    asset, record = await ready(session)
    await service.check_domain(session, asset.id, record)
    second = await hibp_record(session, asset)
    await session.commit()
    published.clear()

    result = await service.check_domain(session, asset.id, second)

    assert len(await exposures(session)) == 6
    assert len(await detected_events(session)) == 6
    assert published == []
    assert (result.new_exposures, result.summary["unchanged"]) == (0, 6)


async def test_unknown_breach_is_fetched_and_stored_before_the_exposure(session, published):
    asset = await monitored_domain(session)
    await hibp_key(session)
    record = await hibp_record(session, asset)
    await session.commit()
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(200, json={"Jane.Doe": ["Adobe"]})
        lookup = router.get(f"{HIBP}/breach/Adobe").respond(200, json=load_fixture("hibp_breach_adobe.json"))

        result = await service.check_domain(session, asset.id, record)

    assert "hibp-api-key" not in lookup.calls.last.request.headers
    (row,) = await exposures(session)
    assert row.breach_name == "Adobe"
    assert await crypto.decrypt_pii(row.email_ciphertext, context="exposure.email") == "jane.doe@corp.example.com"
    assert result.summary["new_exposures"] == 1


async def test_breach_unknown_to_hibp_is_counted_unresolved(session, published):
    asset = await monitored_domain(session)
    await hibp_key(session)
    record = await hibp_record(session, asset)
    await session.commit()
    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(200, json={"a.b": ["Vanished"]})
        router.get(f"{HIBP}/breach/Vanished").respond(404)

        result = await service.check_domain(session, asset.id, record)

    assert await exposures(session) == []
    assert (result.outcome, result.summary["unresolved"]) == ("partial", 1)


async def test_malformed_aliases_are_ignored(session, published):
    asset, record = await ready(session)
    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(
            200, json={"x@evil.example": ["Adobe"], "": ["Adobe"], "has space": ["Adobe"], "ok": ["Adobe"]}
        )

        result = await service.check_domain(session, asset.id, record)

    (row,) = await exposures(session)
    assert row.email_masked == "o***@corp.example.com"
    assert result.summary["invalid_aliases"] == 3


@pytest.mark.parametrize(
    "asset_kw",
    [
        {"monitor_hibp": False},
        {"verified": False, "monitor_hibp": False},
    ],
)
async def test_guard_refuses_domains_that_are_not_verified_and_monitored(session, asset_kw):
    asset = await monitored_domain(session, **asset_kw)
    await hibp_key(session)
    record = await hibp_record(session, asset)
    await session.commit()

    with respx.mock() as router, pytest.raises(service.NotMonitorable):
        await service.check_domain(session, asset.id, record)

    assert router.calls.call_count == 0
    stored = await session.get(ProcessingRecord, record.id, populate_existing=True)
    assert (stored.outcome, stored.result_summary) == ("failed", {"error": "not_monitorable"})


async def test_guard_refuses_non_domain_assets(session):
    from tests.helpers.factories import make_asset

    asset = await make_asset(session, type="hostname", value="mail.corp.example.com")
    await hibp_key(session)
    record = await hibp_record(session, asset)
    await session.commit()

    with respx.mock() as router, pytest.raises(service.NotMonitorable):
        await service.check_domain(session, asset.id, record)

    assert router.calls.call_count == 0


async def test_missing_key_fails_the_record_without_calling_hibp(session):
    asset = await monitored_domain(session)
    record = await hibp_record(session, asset)
    await session.commit()

    with respx.mock() as router, pytest.raises(service.MissingKey):
        await service.check_domain(session, asset.id, record)

    assert router.calls.call_count == 0
    stored = await session.get(ProcessingRecord, record.id, populate_existing=True)
    assert (stored.outcome, stored.result_summary) == ("failed", {"error": "missing_key"})


@pytest.mark.parametrize(("status", "code"), [(401, "invalid_key"), (403, "domain_not_verified"), (500, "hibp_error")])
async def test_hibp_errors_fail_the_record_with_their_code(session, status, code):
    asset, record = await ready(session)
    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(status)

        with pytest.raises(service.CheckFailed) as caught:
            await service.check_domain(session, asset.id, record)

    assert caught.value.code == code
    assert await exposures(session) == []
    stored = await session.get(ProcessingRecord, record.id, populate_existing=True)
    assert (stored.outcome, stored.result_summary) == ("failed", {"error": code})


async def test_hibp_key_never_reaches_logs_or_records(session, caplog):
    asset, record = await ready(session)
    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(401)
        with caplog.at_level("DEBUG"), pytest.raises(service.CheckFailed) as caught:
            await service.check_domain(session, asset.id, record)

    from tests.helpers.exposure_factories import HIBP_KEY

    assert HIBP_KEY not in caplog.text
    assert HIBP_KEY not in str(caught.value)


async def test_record_must_cover_this_asset_and_check_type(session):
    asset, _ = await ready(session)
    other = await monitored_domain(session, value="other.example.com")
    wrong_asset = await hibp_record(session, other)
    wrong_type = await hibp_record(session, asset, check_type="manual_lookup")
    await session.commit()

    with respx.mock() as router:
        for record in (wrong_asset, wrong_type):
            with pytest.raises(ValueError, match="processing record"):
                await service.check_domain(session, asset.id, record)

    assert router.calls.call_count == 0


# --------------------------------------------------------------------------- scheduled runs and task entry points


async def scheduled_records(session) -> list[ProcessingRecord]:
    stmt = select(ProcessingRecord).where(ProcessingRecord.check_type == "hibp_domain_search")
    return list((await session.execute(stmt.execution_options(populate_existing=True))).scalars())


async def test_check_all_domains_uses_one_system_record_per_monitored_domain(session, published):
    from app.config import get_settings
    from app.core.privacy import SYSTEM_PURPOSES
    from tests.helpers.factories import make_asset

    corp = await monitored_domain(session)
    other = await monitored_domain(session, value="other.example.com")
    await make_asset(session, type="domain", value="unmonitored.example.com")
    await make_asset(session, type="domain", value="unverified.example.com", verified=False)
    await make_asset(session, type="hostname", value="vpn.corp.example.com")
    await hibp_key(session)
    await seed_catalog(session)
    await session.commit()

    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(200, json=load_fixture("hibp_breacheddomain.json"))
        router.get(f"{HIBP}/breacheddomain/other.example.com").respond(404)

        result = await service.check_all_domains(session)

    assert result == {"domains": 2, "succeeded": 2, "failed": 0, "skipped": 0, "new_exposures": 6}
    records = {r.subject_ref: r for r in await scheduled_records(session)}
    assert set(records) == {str(corp.id), str(other.id)}
    for record in records.values():
        assert (record.subject_type, record.performed_by, record.performed_by_system) == ("asset", None, "scheduler")
        assert (record.lawful_basis, record.lia_ref) == ("legitimate_interests", get_settings().default_lia_ref)
        assert record.purpose == SYSTEM_PURPOSES["hibp_domain_search"]
        assert record.outcome == "success"
    assert records[str(other.id)].result_summary["aliases_seen"] == 0


async def test_check_all_domains_continues_after_a_failing_domain(session, published):
    await monitored_domain(session)
    await monitored_domain(session, value="other.example.com")
    await hibp_key(session)
    await seed_catalog(session)
    await session.commit()

    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(500)
        router.get(f"{HIBP}/breacheddomain/other.example.com").respond(200, json={"jane.doe": ["Adobe"]})

        result = await service.check_all_domains(session)

    assert result == {"domains": 2, "succeeded": 1, "failed": 1, "skipped": 0, "new_exposures": 1}
    outcomes = sorted((r.outcome, r.result_summary.get("error")) for r in await scheduled_records(session))
    assert outcomes == [("failed", "hibp_error"), ("success", None)]


async def test_scheduled_run_without_key_fails_each_record_without_calling_hibp(session):
    await monitored_domain(session)
    await monitored_domain(session, value="other.example.com")
    await session.commit()

    with respx.mock() as router:
        result = await service.check_all_domains(session)

    assert router.calls.call_count == 0
    assert (result["failed"], result["succeeded"]) == (2, 0)
    assert {r.result_summary["error"] for r in await scheduled_records(session)} == {"missing_key"}


async def test_run_check_ignores_records_that_are_already_closed(session):
    asset, record = await ready(session)
    record.outcome = "success"
    await session.commit()

    with respx.mock() as router:
        assert await service.run_check(session, asset.id, record.id) is None

    assert router.calls.call_count == 0


async def test_run_check_closes_the_record_on_unexpected_errors(session, domain_search, monkeypatch):
    asset, record = await ready(session)

    async def boom(*args, **kwargs):
        raise RuntimeError("database went away")

    monkeypatch.setattr(service, "_store", boom)

    with pytest.raises(RuntimeError):
        await service.run_check(session, asset.id, record.id)

    stored = await session.get(ProcessingRecord, record.id, populate_existing=True)
    assert (stored.outcome, stored.result_summary) == ("failed", {"error": "internal_error"})
    assert await exposures(session) == []


async def test_run_check_returns_none_for_refused_checks(session):
    asset = await monitored_domain(session, monitor_hibp=False)
    record = await hibp_record(session, asset)
    await session.commit()

    assert await service.run_check(session, asset.id, record.id) is None
    stored = await session.get(ProcessingRecord, record.id, populate_existing=True)
    assert stored.outcome == "failed"


async def test_unknown_breach_lookups_are_capped_and_names_validated(session, published):
    asset = await monitored_domain(session)
    await hibp_key(session)
    record = await hibp_record(session, asset)
    await session.commit()
    names = [f"Unknown{i:03d}" for i in range(service.MAX_BREACH_LOOKUPS + 5)] + ["../admin"]
    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(200, json={"jane.doe": names})
        lookups = router.get(url__regex=rf"^{HIBP}/breach/.+").respond(404)

        result = await service.check_domain(session, asset.id, record)

    assert lookups.call_count == service.MAX_BREACH_LOOKUPS
    assert (result.outcome, result.summary["unresolved"]) == ("partial", len(names))
