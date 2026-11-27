"""Delivery: enqueue_for_alert fan-out, deliver() state machine, the SKIP LOCKED sweeper and the Celery wiring."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import uuid

import httpx
import pytest
import respx
from sqlalchemy import select

from app.alerting import notify
from app.core import crypto
from app.models import Notification
from app.outputs import delivery, tasks
from tests.helpers.alerting_factories import make_notification, make_rule
from tests.helpers.factories import make_alert, make_asset
from tests.helpers.outputs_factories import HMAC_KEY, SLACK_HOOK, fake_dns, make_output_channel

HOOK_URL = "https://soar.example.com/hooks/sentinel"
NOW = dt.datetime(2026, 11, 26, 9, 0, tzinfo=dt.UTC)


@pytest.fixture
def dns(monkeypatch):
    return fake_dns(monkeypatch)


async def reload(session, notification_id) -> Notification:
    stmt = select(Notification).where(Notification.id == notification_id).execution_options(populate_existing=True)
    return (await session.execute(stmt)).scalar_one()


async def pending_webhook(session, **alert_kw):
    asset = await make_asset(session, type="hostname", value="vpn.example.com")
    alert = await make_alert(session, asset_id=asset.id, severity="critical", risk_score=95, **alert_kw)
    channel = await make_output_channel(session, type="webhook", secret=HMAC_KEY)
    notification = await make_notification(session, alert_id=alert.id, channel_id=channel.id)
    await session.commit()
    return alert, channel, notification


# --------------------------------------------------------------------------- enqueue_for_alert


async def test_enqueue_creates_one_pending_row_per_eligible_channel(session):
    loud = await make_output_channel(session, min_severity="low")
    exact = await make_output_channel(session, min_severity="high")
    too_high = await make_output_channel(session, min_severity="critical")
    disabled = await make_output_channel(session, enabled=False)
    unattached = await make_output_channel(session)
    rule = await make_rule(session, channel_ids=[loud.id, exact.id, too_high.id, disabled.id, uuid.uuid4()])
    alert = await make_alert(session, severity="high", rule_id=rule.id)

    created = await notify.enqueue_for_alert(session, alert, rule)

    assert {n.channel_id for n in created} == {loud.id, exact.id}
    assert all(n.status == "pending" and n.attempts == 0 and n.alert_id == alert.id for n in created)
    rows = (await session.execute(select(Notification.channel_id))).scalars().all()
    assert sorted(rows) == sorted([loud.id, exact.id])
    assert unattached.id not in rows


async def test_enqueue_skips_duplicates_and_rules_without_channels(session):
    channel = await make_output_channel(session)
    rule = await make_rule(session, channel_ids=[channel.id, channel.id])
    alert = await make_alert(session, severity="medium")
    assert len(await notify.enqueue_for_alert(session, alert, rule)) == 1
    assert await notify.enqueue_for_alert(session, alert, rule) == []
    assert await notify.enqueue_for_alert(session, alert, None) == []
    assert await notify.enqueue_for_alert(session, alert, await make_rule(session)) == []
    assert len((await session.execute(select(Notification))).scalars().all()) == 1


# --------------------------------------------------------------------------- deliver


@respx.mock
async def test_deliver_success_marks_sent(session, dns):
    alert, _, notification = await pending_webhook(session)
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(202))

    assert await delivery.deliver(notification.id, now=NOW) == "sent"

    row = await reload(session, notification.id)
    assert (row.status, row.attempts, row.sent_at, row.last_error, row.next_attempt_at) == ("sent", 1, NOW, None, None)
    payload = json.loads(route.calls.last.request.content)
    assert (payload["id"], payload["asset"], payload["severity"]) == (str(alert.id), "vpn.example.com", "critical")
    assert payload["url"] == f"http://testserver/alerts/{alert.id}"


@respx.mock
async def test_deliver_is_idempotent_for_sent_and_dead_rows(session, dns):
    _, channel, notification = await pending_webhook(session)
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(200))
    assert await delivery.deliver(notification.id, now=NOW) == "sent"
    assert await delivery.deliver(notification.id, now=NOW) == "sent"
    other = await make_alert(session)
    dead = await make_notification(session, alert_id=other.id, channel_id=channel.id, status="dead", attempts=6)
    await session.commit()
    assert await delivery.deliver(dead.id, now=NOW) == "dead"
    assert route.call_count == 1
    assert (await reload(session, notification.id)).attempts == 1
    assert await delivery.deliver(uuid.uuid4(), now=NOW) is None


@respx.mock
async def test_failure_schedules_a_jittered_retry_with_a_sanitized_error(session, dns):
    asset = await make_asset(session)
    alert = await make_alert(session, asset_id=asset.id)
    channel = await make_output_channel(session, type="slack", secret=SLACK_HOOK)
    notification = await make_notification(session, alert_id=alert.id, channel_id=channel.id)
    await session.commit()
    respx.post(SLACK_HOOK).mock(return_value=httpx.Response(403, text="invalid_token"))

    assert await delivery.deliver(notification.id, now=NOW) == "retrying"

    row = await reload(session, notification.id)
    assert row.attempts == 1 and row.sent_at is None
    assert 24 <= (row.next_attempt_at - NOW).total_seconds() <= 36
    assert "403" in row.last_error and "invalid_token" in row.last_error
    assert "/services/" not in row.last_error and len(row.last_error) <= 500


@respx.mock
async def test_retry_waits_until_due_then_goes_dead_after_six_attempts(session, dns):
    _, _, notification = await pending_webhook(session)
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(503))
    now = NOW
    delays = []
    for attempt in range(1, 7):
        status = await delivery.deliver(notification.id, now=now)
        row = await reload(session, notification.id)
        assert row.attempts == attempt
        if attempt < 6:
            assert status == "retrying"
            assert await delivery.deliver(notification.id, now=now) == "retrying"  # not due yet: no send
            delays.append((row.next_attempt_at - now).total_seconds())
            now = row.next_attempt_at
        else:
            assert status == "dead" and row.next_attempt_at is None
    assert route.call_count == 6
    for delay, base in zip(delays, (30, 120, 480, 1800, 7200), strict=True):
        assert base * 0.8 <= delay <= base * 1.2
    assert await delivery.deliver(notification.id, now=now + dt.timedelta(days=1)) == "dead"
    assert route.call_count == 6


@respx.mock
async def test_secret_is_bound_to_the_channel_id(session, dns):
    _, channel, notification = await pending_webhook(session)
    channel.secret_ciphertext = await crypto.encrypt_secret(HMAC_KEY, context=f"channel:{uuid.uuid4()}")
    await session.commit()
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(200))
    assert await delivery.deliver(notification.id, now=NOW) == "retrying"
    assert not route.called
    assert "CryptoError" in (await reload(session, notification.id)).last_error


@respx.mock
async def test_disabled_channel_fails_without_sending(session, dns):
    _, channel, notification = await pending_webhook(session)
    channel.enabled = False
    await session.commit()
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(200))
    assert await delivery.deliver(notification.id, now=NOW) == "failed"
    assert not route.called
    assert (await reload(session, notification.id)).last_error == "channel is disabled"


@respx.mock
async def test_errors_never_store_secrets(session, dns):
    _, _, notification = await pending_webhook(session)
    respx.post(HOOK_URL).mock(side_effect=httpx.ConnectError(f"cannot connect, key={HMAC_KEY} {HMAC_KEY}"))
    await delivery.deliver(notification.id, now=NOW)
    row = await reload(session, notification.id)
    assert HMAC_KEY not in row.last_error and row.last_error.startswith("ConnectError")


# --------------------------------------------------------------------------- sweeper


@respx.mock
async def test_sweep_delivers_pending_and_due_retrying_rows_in_bounded_batches(session, dns):
    channel = await make_output_channel(session, type="webhook", secret=HMAC_KEY)
    alerts = [await make_alert(session) for _ in range(5)]
    pending = [await make_notification(session, alert_id=a.id, channel_id=channel.id) for a in alerts[:3]]
    due = await make_notification(
        session, alert_id=alerts[3].id, channel_id=channel.id, status="retrying", attempts=1,
        next_attempt_at=NOW - dt.timedelta(seconds=1),
    )  # fmt: skip
    later = await make_notification(
        session, alert_id=alerts[4].id, channel_id=channel.id, status="retrying", attempts=1,
        next_attempt_at=NOW + dt.timedelta(minutes=5),
    )  # fmt: skip
    await session.commit()
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(200))

    assert await delivery.sweep(batch_size=3, now=NOW) == {"sent": 3}
    assert await delivery.sweep(batch_size=3, now=NOW) == {"sent": 1}
    assert await delivery.sweep(batch_size=3, now=NOW) == {}

    assert route.call_count == 4
    for n in [*pending, due]:
        assert (await reload(session, n.id)).status == "sent"
    assert (await reload(session, later.id)).status == "retrying"


@respx.mock
async def test_concurrent_sweeps_never_send_twice(session, dns):
    channel = await make_output_channel(session, type="webhook", secret=HMAC_KEY)
    for _ in range(4):
        await make_notification(session, alert_id=(await make_alert(session)).id, channel_id=channel.id)
    await session.commit()

    async def slow_receiver(request):
        await asyncio.sleep(0.05)
        return httpx.Response(200)

    route = respx.post(HOOK_URL).mock(side_effect=slow_receiver)
    results = await asyncio.gather(*(delivery.sweep(now=NOW) for _ in range(3)))

    assert route.call_count == 4
    assert sum(r.get("sent", 0) for r in results) == 4
    statuses = (await session.execute(select(Notification.status))).scalars().all()
    assert statuses == ["sent"] * 4


# --------------------------------------------------------------------------- celery wiring


def test_tasks_and_beat_schedule():
    from app.workers.celery_app import celery_app

    assert tasks.BEAT_SCHEDULE["notify-sweep"]["task"] == "sentinel.notify.sweep"
    assert tasks.BEAT_SCHEDULE["notify-sweep"]["schedule"] == 30.0
    assert {"sentinel.notify.deliver", "sentinel.notify.sweep"} <= set(celery_app.tasks)
    assert celery_app.amqp.router.route({}, "sentinel.notify.sweep")["queue"].name == "notify"


def test_enqueue_deliver_sends_a_json_serializable_id(monkeypatch):
    sent = []
    monkeypatch.setattr(tasks.deliver_notification, "delay", lambda *args: sent.append(args))
    notification_id = uuid.uuid4()
    tasks.enqueue_deliver(notification_id)
    assert sent == [(str(notification_id),)]
