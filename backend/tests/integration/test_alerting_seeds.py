"""Default rules: seeded idempotently by name, no channels, and they fire as documented."""

from __future__ import annotations

from sqlalchemy import func, select, update

from app.alerting import notify, seeds
from app.alerting.conditions import validate_conditions
from app.models import Alert, AlertRule
from tests.helpers.alerting_factories import (
    emit_and_dispatch,
    feed_failed_payload,
    ioc_match_payload,
    kev_added_payload,
    vuln_match_payload,
)
from tests.helpers.factories import make_asset

EXPECTED = {
    "KEV vulnerability on organization asset": (
        "vuln.asset_match",
        {"field": "cve.kev", "op": "eq", "value": True},
        "high",
        86400,
    ),
    "Critical CVE on organization asset": (
        "vuln.asset_match",
        {"field": "cve.cvss", "op": "gte", "value": 9.0},
        None,
        86400,
    ),
    "New CISA KEV entry": ("vuln.kev_added", {}, None, 86400),
    "Threat intelligence hit on organization asset": (
        "ioc.asset_match",
        {"field": "ioc.confidence", "op": "gte", "value": 50},
        None,
        86400,
    ),
    "Credential exposure detected": ("exposure.detected", {}, None, 86400),
    "Feed failing repeatedly": (
        "feed.failed",
        {"field": "feed.consecutive_failures", "op": "gte", "value": 3},
        None,
        86400,
    ),
}


def test_default_rule_conditions_are_valid():
    for rule in seeds.DEFAULT_RULES:
        assert validate_conditions(rule["event_type"], rule["conditions"]) == []


async def test_default_rules_are_seeded(session):
    rules = {r.name: r for r in (await session.execute(select(AlertRule))).scalars()}
    assert set(rules) == set(EXPECTED)
    for name, (event_type, conditions, floor, window) in EXPECTED.items():
        rule = rules[name]
        assert (rule.event_type, rule.conditions, rule.severity_floor, rule.dedup_window_seconds) == (
            event_type,
            conditions,
            floor,
            window,
        )
        assert rule.enabled is True
        assert rule.channel_ids == []
        assert rule.severity_override is None
        assert rule.description
        assert rule.version == 1


async def test_seeding_is_idempotent_and_keeps_local_edits(session, engine):
    await session.execute(update(AlertRule).where(AlertRule.name == "New CISA KEV entry").values(enabled=False))
    await session.commit()
    async with engine.begin() as conn:
        await seeds.apply(conn)
        await seeds.apply(conn)
    assert await session.scalar(select(func.count()).select_from(AlertRule)) == len(EXPECTED)
    session.expire_all()
    rule = (await session.execute(select(AlertRule).where(AlertRule.name == "New CISA KEV entry"))).scalar_one()
    assert rule.enabled is False


async def test_default_rules_fire(session, sessionmaker, monkeypatch):
    async def no_channels(session, alert, rule):
        return []

    monkeypatch.setattr(notify, "enqueue_for_alert", no_channels)
    asset = await make_asset(session, type="hostname", value="vpn.example.com", criticality=3, internet_facing=True)
    await session.commit()

    await emit_and_dispatch(session, sessionmaker, "vuln.asset_match", vuln_match_payload(asset.id, cvss_score=7.2))
    await emit_and_dispatch(session, sessionmaker, "vuln.kev_added", kev_added_payload())
    await emit_and_dispatch(session, sessionmaker, "ioc.asset_match", ioc_match_payload(asset.id, confidence=40))
    await emit_and_dispatch(session, sessionmaker, "feed.failed", feed_failed_payload(consecutive_failures=2))
    await emit_and_dispatch(session, sessionmaker, "feed.failed", feed_failed_payload(consecutive_failures=3))

    rows = (
        await session.execute(select(AlertRule.name, Alert.severity).join(AlertRule, AlertRule.id == Alert.rule_id))
    ).all()
    fired = dict(rows)
    assert set(fired) == {"KEV vulnerability on organization asset", "New CISA KEV entry", "Feed failing repeatedly"}
    # CVSS 7.2 KEV + ransomware on a criticality-3 asset: 72 x 0.9 + 20 = 84.8 -> 85 high
    assert fired["KEV vulnerability on organization asset"] == "high"
