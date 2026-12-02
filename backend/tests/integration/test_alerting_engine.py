"""Alert engine: outbox events -> enabled rules -> risk/ATT&CK -> create or dedupe alerts."""

from __future__ import annotations

import asyncio
import datetime as dt
import uuid
from decimal import Decimal

import pytest
from sqlalchemy import select, text, update

from app.alerting import engine, handlers, notify, templates
from app.core import events
from app.models import Alert, AlertRule, AuditLog, EventOutbox
from tests.helpers.alerting_factories import (
    emit_and_dispatch,
    emit_event,
    exposure_payload,
    feed_failed_payload,
    ioc_match_payload,
    ioc_payload,
    make_rule,
    regional_match_payload,
    seed_attack_catalogue,
    vuln_match_payload,
)
from tests.helpers.factories import make_asset

KEV = {"field": "cve.kev", "op": "eq", "value": True}


@pytest.fixture(autouse=True)
async def only_test_rules(session):
    """Default rules are seeded for every test; disable them so each test controls the rule set."""
    await session.execute(update(AlertRule).values(enabled=False))
    await session.commit()


@pytest.fixture
def published(monkeypatch):
    sent: list[tuple[str, dict]] = []

    async def record(event_type, data):
        sent.append((event_type, data))

    monkeypatch.setattr(events, "publish_realtime", record)
    return sent


@pytest.fixture
def notified(monkeypatch):
    calls: list[tuple[uuid.UUID, uuid.UUID | None]] = []

    async def record(session, alert, rule):
        calls.append((alert.id, rule.id if rule else None))
        return []

    monkeypatch.setattr(notify, "enqueue_for_alert", record)
    return calls


async def all_alerts(session) -> list[Alert]:
    stmt = select(Alert).order_by(Alert.created_at).execution_options(populate_existing=True)
    return list((await session.execute(stmt)).scalars())


async def firewall(session, **kw):
    values = {"type": "hostname", "value": "fw01.example.com", "criticality": 5, "internet_facing": True}
    values.update(kw)
    asset = await make_asset(session, **values)
    await session.commit()
    return asset


# --------------------------------------------------------------------------- creation


async def test_vulnerability_match_creates_a_scored_tagged_alert(session, sessionmaker, published, notified):
    asset = await firewall(session)
    rule = await make_rule(session, conditions=KEV, attack_techniques=["T1133"])
    await session.commit()

    event_id = await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))

    (alert,) = await all_alerts(session)
    assert alert.rule_id == rule.id
    assert alert.event_type == "vuln.asset_match"
    assert alert.title == "CVE-2024-3400 (CVSS 10.0, CISA KEV) affects fw01.example.com"
    assert alert.summary
    assert (alert.risk_score, alert.severity) == (100, "critical")
    assert alert.score_breakdown["model"] == "vulnerability"
    assert alert.score_breakdown["kev_bonus"] == 15
    assert alert.cvss_score == Decimal("10.0")
    assert (alert.asset_id, alert.asset_criticality) == (asset.id, 5)
    assert (alert.entity_type, alert.entity_id) == ("vulnerability", "CVE-2024-3400")
    assert alert.fingerprint == templates.fingerprint(rule.id, f"vuln:CVE-2024-3400:asset:{asset.id}")
    assert alert.attack_techniques == ["T1133", "T1190"]  # rule + heuristic (KEV on an internet-facing asset)
    assert alert.evidence["attack_sources"] == {"T1133": "rule", "T1190": "heuristic"}
    assert alert.evidence["event_ids"] == [event_id]
    assert alert.evidence["cve_id"] == "CVE-2024-3400"
    assert (alert.status, alert.occurrences, alert.tags) == ("new", 1, [])
    assert alert.first_seen_at == alert.last_seen_at
    status = await session.scalar(select(EventOutbox.status).where(EventOutbox.id == event_id))
    assert status == "done"


async def test_creation_notifies_audits_and_publishes(session, sessionmaker, published, notified):
    asset = await firewall(session)
    rule = await make_rule(session, conditions=KEV)
    await session.commit()
    event_id = await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    (alert,) = await all_alerts(session)

    assert notified == [(alert.id, rule.id)]

    entry = (await session.execute(select(AuditLog).where(AuditLog.action == "alert.create"))).scalar_one()
    assert (entry.actor_type, entry.target_type, entry.target_id) == ("system", "alert", str(alert.id))
    assert entry.details["event_id"] == event_id
    assert entry.details["rule_id"] == str(rule.id)

    ((kind, data),) = published
    assert kind == "alert.created"
    assert data["id"] == str(alert.id)
    assert data["rule"] == {"id": str(rule.id), "name": rule.name}
    assert data["asset"] == {"id": str(asset.id), "value": "fw01.example.com", "criticality": 5}
    assert (data["status"], data["severity"], data["risk_score"]) == ("new", "critical", 100)
    assert data["assignee"] is None
    assert set(data) == {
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


async def test_realtime_push_waits_for_the_commit(session, published, notified):
    asset = await firewall(session)
    await make_rule(session, conditions=KEV)
    event_id = await emit_event(session, "vuln.asset_match", vuln_match_payload(asset.id))
    event = await session.get(EventOutbox, event_id)
    created = await engine.process_event(session, event)
    assert len(created) == 1
    assert published == []
    await session.commit()
    assert [p[0] for p in published] == ["alert.created"]


async def test_rules_that_do_not_apply_create_nothing(session, sessionmaker, published, notified):
    asset = await firewall(session)
    await make_rule(session, conditions={"field": "cve.cvss", "op": "lt", "value": 5})
    await make_rule(session, conditions={}, enabled=False)
    await make_rule(session, conditions={}, event_type="vuln.created")
    await session.commit()
    event_id = await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    assert await all_alerts(session) == []
    assert await session.scalar(select(EventOutbox.status).where(EventOutbox.id == event_id)) == "done"
    assert published == notified == []


async def test_severity_floor_and_override(session, sessionmaker, published, notified):
    asset = await firewall(session, criticality=1, internet_facing=False)
    floor = await make_rule(session, conditions={}, severity_floor="critical")
    override = await make_rule(session, conditions={}, severity_override="info")
    await session.commit()
    payload = vuln_match_payload(asset.id, cvss_score=7.5, kev=False, kev_ransomware=None)
    await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", payload)
    by_rule = {a.rule_id: a for a in await all_alerts(session)}
    assert by_rule[floor.id].risk_score == by_rule[override.id].risk_score == 53  # 75 x 0.7
    assert by_rule[floor.id].severity == "critical"
    assert by_rule[override.id].severity == "info"
    assert by_rule[floor.id].score_breakdown["severity_from_score"] == "medium"
    assert by_rule[override.id].score_breakdown["severity_override"] == "info"


async def test_unknown_techniques_are_dropped_once_the_catalogue_is_synced(session, sessionmaker, notified):
    await seed_attack_catalogue(session)  # has T1190, lacks T1133
    asset = await firewall(session)
    await make_rule(session, conditions=KEV, attack_techniques=["T1133", "T1566"])
    await session.commit()
    await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    (alert,) = await all_alerts(session)
    assert alert.attack_techniques == ["T1566", "T1190"]


async def test_missing_asset_falls_back_to_the_no_asset_factor(session, sessionmaker, notified):
    await make_rule(session, conditions={})
    await session.commit()
    payload = vuln_match_payload(uuid.uuid4(), cvss_score=7.5, kev=False, kev_ransomware=None)
    await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", payload)
    (alert,) = await all_alerts(session)
    assert (alert.asset_id, alert.asset_criticality) == (None, None)
    assert alert.risk_score == 68  # 75 x 0.9
    assert "an organization asset" in alert.title


async def test_invalid_stored_rules_are_skipped(session, sessionmaker, notified):
    asset = await firewall(session)
    await make_rule(session, conditions={"field": "cve.nope", "op": "eq", "value": 1})
    good = await make_rule(session, conditions={})
    await session.commit()
    event_id = await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    assert [a.rule_id for a in await all_alerts(session)] == [good.id]
    assert await session.scalar(select(EventOutbox.status).where(EventOutbox.id == event_id)) == "done"


# --------------------------------------------------------------------------- other event types


async def test_ioc_asset_match(session, sessionmaker, notified):
    asset = await make_asset(session, type="domain", value="corp.example.com", criticality=4)
    rule = await make_rule(
        session, event_type="ioc.asset_match", conditions={"field": "ioc.confidence", "op": "gte", "value": 50}
    )
    await session.commit()
    payload = ioc_match_payload(asset.id)
    await emit_and_dispatch(session, sessionmaker, "ioc.asset_match", payload)
    (alert,) = await all_alerts(session)
    assert (alert.risk_score, alert.severity) == (85, "high")  # (75 + 10 C2) x 1.0
    assert (alert.entity_type, alert.entity_id) == ("ioc", payload["ioc_id"])
    assert alert.fingerprint == templates.fingerprint(rule.id, f"ioc:{payload['ioc_id']}:asset:{asset.id}")
    assert alert.attack_techniques == ["T1071"]
    assert alert.cvss_score is None
    assert alert.evidence["value"] == "203.0.113.45"


async def test_ioc_created_has_no_asset(session, sessionmaker, notified):
    await make_rule(
        session,
        event_type="ioc.created",
        conditions={"field": "ioc.threat_types", "op": "contains", "value": "botnet_cc"},
    )
    await session.commit()
    await emit_and_dispatch(session, sessionmaker, "ioc.created", ioc_payload())
    (alert,) = await all_alerts(session)
    assert (alert.asset_id, alert.risk_score) == (None, 77)  # (75 + 10) x 0.9 = 76.5


async def test_exposure_alert_evidence_holds_no_personal_data(session, sessionmaker, notified):
    asset = await make_asset(session, type="domain", value="example.com", criticality=3)
    await make_rule(session, event_type="exposure.detected", conditions={})
    await session.commit()
    payload = exposure_payload(asset.id)
    await emit_and_dispatch(session, sessionmaker, "exposure.detected", payload)
    (alert,) = await all_alerts(session)
    assert set(alert.evidence) == {"exposure_id", "email_masked", "event_ids", "attack_sources"}
    assert alert.evidence["email_masked"] == "j***@example.com"
    assert "j***" not in alert.title + (alert.summary or "")
    assert alert.attack_techniques == ["T1078", "T1589.001"]
    assert (alert.entity_type, alert.entity_id) == ("exposure", payload["exposure_id"])
    assert (alert.risk_score, alert.severity) == (77, "high")


async def test_regional_asset_match_alerts_once_per_incident_and_asset(session, sessionmaker, notified):
    asset = await make_asset(session, type="domain", value="bank-victim.uz", criticality=4)
    await make_rule(
        session,
        event_type="regional.asset_match",
        conditions={"all": [{"field": "regional.countries", "op": "contains", "value": "UZ"}]},
    )
    await session.commit()
    first = regional_match_payload(asset.id)
    await emit_and_dispatch(session, sessionmaker, "regional.asset_match", first)
    await emit_and_dispatch(session, sessionmaker, "regional.asset_match", regional_match_payload(asset.id))
    (alert,) = await all_alerts(session)
    assert (alert.entity_type, alert.entity_id) == ("regional_incident", first["incident_id"])
    assert alert.occurrences == 2 and alert.title == "Regional phishing fraud report mentions bank-victim.uz"
    assert alert.evidence["matched"] == "bank-victim.uz" and alert.evidence["source_key"] == "uz_news"
    assert alert.severity in {"medium", "high"}


async def test_feed_failures_dedupe_per_source(session, sessionmaker, notified):
    await make_rule(session, event_type="feed.failed", conditions={})
    await session.commit()
    first = feed_failed_payload(consecutive_failures=3)
    second = feed_failed_payload(consecutive_failures=4, error="HTTP 429 Too Many Requests")
    await emit_and_dispatch(session, sessionmaker, "feed.failed", first)
    await emit_and_dispatch(session, sessionmaker, "feed.failed", second)
    (alert,) = await all_alerts(session)
    assert (alert.risk_score, alert.severity, alert.occurrences) == (30, "low", 2)
    assert (alert.entity_type, alert.entity_id) == ("feed_run", first["run_id"])
    assert alert.evidence["run_id"] == second["run_id"]
    assert alert.evidence["consecutive_failures"] == 4


async def test_feed_failed_rule_on_a_regional_source_key_fires_only_for_that_source(session, sessionmaker, notified):
    # RG-02e: the runner emits feed.failed for regional sources as for the built-in feeds; a rule names the key
    await make_rule(
        session, event_type="feed.failed", conditions={"field": "feed.source_key", "op": "eq", "value": "uz_cert_news"}
    )
    await session.commit()
    regional = feed_failed_payload(source_key="uz_cert_news", error="regional fetch: HTTP 503")
    await emit_and_dispatch(session, sessionmaker, "feed.failed", feed_failed_payload(source_key="otx"))
    await emit_and_dispatch(session, sessionmaker, "feed.failed", regional)
    (alert,) = await all_alerts(session)
    assert (alert.entity_type, alert.entity_id) == ("feed_run", regional["run_id"])
    assert alert.evidence["source_key"] == "uz_cert_news"


# --------------------------------------------------------------------------- dedup


async def test_repeat_inside_the_window_increments_the_open_alert(session, sessionmaker, published, notified):
    asset = await firewall(session)
    await make_rule(session, conditions=KEV)
    await session.commit()
    first = await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    second = await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    (alert,) = await all_alerts(session)
    assert alert.occurrences == 2
    assert alert.last_seen_at > alert.first_seen_at
    assert alert.evidence["event_ids"] == [first, second]
    assert [p[0] for p in published] == ["alert.created", "alert.updated"]
    assert published[1][1]["occurrences"] == 2
    assert len(notified) == 1


async def test_dedup_escalates_but_never_lowers(session, sessionmaker, notified):
    asset = await firewall(session, criticality=3, internet_facing=False)
    await make_rule(session, conditions={})
    await session.commit()
    plain = {"kev": False, "kev_ransomware": None}
    for cvss in (7.5, 9.8, 5.0):
        await emit_and_dispatch(
            session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id, cvss_score=cvss, **plain)
        )
    (alert,) = await all_alerts(session)
    assert alert.occurrences == 3
    assert (alert.risk_score, alert.severity) == (88, "high")  # 98 x 0.9 = 88.2; the later 45 never lowers it
    assert alert.cvss_score == Decimal("9.8")
    assert alert.score_breakdown["cvss"] == 9.8


async def test_closed_alerts_do_not_absorb_new_occurrences(session, sessionmaker, notified):
    asset = await firewall(session)
    await make_rule(session, conditions=KEV)
    await session.commit()
    await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    await session.execute(update(Alert).values(status="resolved", resolved_at=dt.datetime.now(dt.UTC)))
    await session.commit()
    await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    alerts = await all_alerts(session)
    assert [a.status for a in alerts] == ["resolved", "new"]
    assert alerts[0].fingerprint == alerts[1].fingerprint
    assert len(notified) == 2


async def test_open_alert_outside_the_window_still_absorbs_via_the_unique_index(session, sessionmaker, notified):
    asset = await firewall(session)
    await make_rule(session, conditions=KEV, dedup_window_seconds=3600)
    await session.commit()
    await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    await session.execute(text("UPDATE alerts SET last_seen_at = now() - interval '2 days'"))
    await session.commit()
    second = await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id))
    (alert,) = await all_alerts(session)
    assert alert.occurrences == 2
    assert second in alert.evidence["event_ids"]
    assert len(notified) == 1
    assert await session.scalar(select(EventOutbox.status).where(EventOutbox.id == second)) == "done"


async def test_concurrent_events_for_one_fingerprint_create_one_alert(session, sessionmaker, notified):
    asset = await firewall(session)
    await make_rule(session, conditions=KEV)
    await session.commit()
    await emit_event(session, "vuln.asset_match", vuln_match_payload(asset.id))
    await emit_event(session, "vuln.asset_match", vuln_match_payload(asset.id))
    await asyncio.gather(
        events.dispatch_pending(sessionmaker, batch_size=1), events.dispatch_pending(sessionmaker, batch_size=1)
    )
    while await events.dispatch_pending(sessionmaker):
        pass
    (alert,) = await all_alerts(session)
    assert alert.occurrences == 2
    statuses = (await session.execute(select(EventOutbox.status))).scalars().all()
    assert statuses == ["done", "done"]


# --------------------------------------------------------------------------- redelivery


async def test_redelivered_event_is_a_no_op(session, published, notified):
    asset = await firewall(session)
    await make_rule(session, conditions=KEV)
    first = await session.get(EventOutbox, await emit_event(session, "vuln.asset_match", vuln_match_payload(asset.id)))
    second = await session.get(EventOutbox, await emit_event(session, "vuln.asset_match", vuln_match_payload(asset.id)))
    for event in (first, second, first, second):
        await engine.process_event(session, event)
        await session.commit()
    (alert,) = await all_alerts(session)
    assert alert.occurrences == 2
    assert alert.evidence["event_ids"] == [first.id, second.id]
    assert len(notified) == 1
    assert [p[0] for p in published] == ["alert.created", "alert.updated"]


async def test_redelivery_after_the_alert_was_closed_does_not_reopen_or_duplicate(session, notified):
    asset = await firewall(session)
    await make_rule(session, conditions=KEV)
    event = await session.get(EventOutbox, await emit_event(session, "vuln.asset_match", vuln_match_payload(asset.id)))
    await engine.process_event(session, event)
    await session.commit()
    await session.execute(update(Alert).values(status="false_positive", resolved_at=dt.datetime.now(dt.UTC)))
    await session.commit()
    await engine.process_event(session, event)
    await session.commit()
    (alert,) = await all_alerts(session)
    assert alert.status == "false_positive"


async def test_retry_caused_by_another_handler_does_not_duplicate(session, sessionmaker, published, notified):
    asset = await firewall(session)
    await make_rule(session, conditions=KEV)
    await session.commit()
    registry = events.HandlerRegistry()
    registry.add("vuln.asset_match", handlers.handle_alert_event)
    calls = 0

    async def flaky_indexer(s, ev):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("search index unavailable")

    registry.add("vuln.asset_match", flaky_indexer)
    event_id = await emit_event(session, "vuln.asset_match", vuln_match_payload(asset.id))
    await events.dispatch_pending(sessionmaker, registry=registry)
    await session.execute(text("UPDATE event_outbox SET available_at = now() - interval '1 second'"))
    await session.commit()
    await events.dispatch_pending(sessionmaker, registry=registry)

    assert await session.scalar(select(EventOutbox.status).where(EventOutbox.id == event_id)) == "done"
    (alert,) = await all_alerts(session)
    assert alert.occurrences == 1
    assert len(notified) == 1
    assert [p[0] for p in published] == ["alert.created"]


def test_a_handler_is_registered_for_every_alert_event_type():
    from app.models.alerting import ALERT_EVENT_TYPES

    events.load_handlers()
    for event_type in ALERT_EVENT_TYPES:
        assert handlers.handle_alert_event in events.default_registry().matching(event_type)
    assert handlers.handle_alert_event not in events.default_registry().matching("ioc.updated")
