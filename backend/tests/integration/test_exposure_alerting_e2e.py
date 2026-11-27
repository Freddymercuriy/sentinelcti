"""End to end: an HIBP domain search finds a new exposure -> exposure.detected -> outbox dispatch -> the real alert
engine raises an alert through the seeded default rule "Credential exposure detected"."""

from __future__ import annotations

import json

import respx
from sqlalchemy import select

from app.alerting.seeds import rule_id
from app.core import events
from app.exposure import service
from app.models import Alert, AlertRule, EventOutbox, Exposure
from tests.helpers.exposure_factories import DOMAIN, HIBP, hibp_key, hibp_record, monitored_domain, seed_catalog

RULE = "Credential exposure detected"


async def alerts(session) -> list[Alert]:
    stmt = select(Alert).order_by(Alert.created_at).execution_options(populate_existing=True)
    return list((await session.execute(stmt)).scalars())


async def test_detected_exposures_become_alerts_through_the_default_rule(session, sessionmaker, monkeypatch):
    pushed: list[tuple[str, dict]] = []

    async def capture(event_type, data):
        pushed.append((event_type, data))

    monkeypatch.setattr(events, "publish_realtime", capture)
    rule = await session.get(AlertRule, rule_id(RULE))
    assert (rule.name, rule.event_type, rule.enabled) == (RULE, "exposure.detected", True)
    asset = await monitored_domain(session, criticality=4)
    await hibp_key(session)
    await seed_catalog(session)
    record = await hibp_record(session, asset)
    await session.commit()

    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(
            200, json={"j.smith": ["AlienStealerLogs"], "hr.payroll": ["AshleyMadison"]}
        )
        result = await service.check_domain(session, asset.id, record)
    while await events.dispatch_pending(sessionmaker):
        pass

    assert result.new_exposures == 2
    stealer = await session.scalar(select(Exposure).where(Exposure.breach_name == "AlienStealerLogs"))
    sensitive = await session.scalar(select(Exposure).where(Exposure.breach_name == "AshleyMadison"))
    by_entity = {alert.entity_id: alert for alert in await alerts(session)}
    assert set(by_entity) == {str(stealer.id), str(sensitive.id)}

    alert = by_entity[str(stealer.id)]
    assert (alert.rule_id, alert.event_type, alert.entity_type) == (rule.id, "exposure.detected", "exposure")
    # stealer log base 85 x criticality-4 factor 1.0 -> 85 (high); the engine scores with app.core.risk too.
    assert (alert.risk_score, alert.severity) == (stealer.risk_score, stealer.severity) == (85, "high")
    assert alert.title == f"Credential exposure on {DOMAIN} in the AlienStealerLogs breach"
    assert alert.evidence["exposure_id"] == str(stealer.id)
    assert alert.evidence["email_masked"] == "j***@corp.example.com"
    assert by_entity[str(sensitive.id)].title == f"Credential exposure on {DOMAIN} in a sensitive breach"
    for row in by_entity.values():
        text = json.dumps([row.title, row.summary, row.evidence], default=str)
        assert "j.smith" not in text and "hr.payroll" not in text
        assert "AshleyMadison" not in text
    outbox = await session.execute(select(EventOutbox.status).where(EventOutbox.event_type == "exposure.detected"))
    assert set(outbox.scalars()) == {"done"}
    assert ("exposure.detected", {"id": str(stealer.id), "severity": "high"}) in pushed
    assert any(event_type == "alert.created" for event_type, _ in pushed)


async def test_rerunning_the_check_raises_no_duplicate_alerts(session, sessionmaker, monkeypatch):
    async def quiet(event_type, data):
        return None

    monkeypatch.setattr(events, "publish_realtime", quiet)
    asset = await monitored_domain(session)
    await hibp_key(session)
    await seed_catalog(session)
    first = await hibp_record(session, asset)
    await session.commit()

    with respx.mock() as router:
        router.get(f"{HIBP}/breacheddomain/{DOMAIN}").respond(200, json={"jane.doe": ["Adobe"]})
        await service.check_domain(session, asset.id, first)
        second = await hibp_record(session, asset)
        await session.commit()
        await service.check_domain(session, asset.id, second)
    while await events.dispatch_pending(sessionmaker):
        pass

    assert len(await alerts(session)) == 1
