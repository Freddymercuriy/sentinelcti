"""Publication flow on the test database: policy -> plan -> send, digest, retries, and the safety rules.

The Telegram Bot API is mocked with respx; no request reaches Telegram. Tokens are random per test.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import secrets
import uuid
from decimal import Decimal

import httpx
import pytest
import respx
from sqlalchemy import func, select

from app.core import crypto
from app.core.privacy import purge_expired
from app.models import Alert, Notification, NotificationChannel, RegionalIncident, RegionalSettings
from app.models.regional import RegionalPublication
from app.outputs.channels.telegram import API_BASE
from app.outputs.delivery import MAX_ATTEMPTS
from app.regional.publish import digest, sender
from tests.helpers.regional_factories import make_item, make_profile, make_regional_source

NOW = dt.datetime(2026, 12, 6, 6, 30, tzinfo=dt.UTC)  # 11:30 in Tashkent (UTC+5)
CHAT = "@example_channel"


def random_token() -> str:
    return f"{secrets.randbelow(10**9) + 10**9}:{secrets.token_urlsafe(30)[:35]}"


async def no_sleep(_seconds: float) -> None:
    return None


THROTTLE = sender.throttle_chat


@pytest.fixture(autouse=True)
def _redis(fake_redis, monkeypatch):
    async def free(chat_id, *, sleep=no_sleep):
        return True

    monkeypatch.setattr(sender, "throttle_chat", free)  # spacing is tested on its own (test_throttle_...)
    return fake_redis


async def make_channel(session, token: str, *, enabled=True, regional_feed=True, name="Feed") -> NotificationChannel:
    channel = NotificationChannel(
        id=uuid.uuid4(),
        type="telegram",
        name=name,
        enabled=enabled,
        config={"chat_id": CHAT, "regional_feed": regional_feed},
    )
    channel.secret_ciphertext = await crypto.encrypt_secret(token, context=f"channel:{channel.id}")
    session.add(channel)
    await session.flush()
    return channel


async def set_publishing(session, enabled: bool, *, since: dt.datetime | None = None) -> None:
    row = await session.get(RegionalSettings, 1)
    row.publishing = {"enabled": enabled, "enabled_at": (since or NOW - dt.timedelta(days=30)).isoformat()}
    await session.flush()


async def make_incident(
    session,
    *,
    connector="rss",
    reliability="A",
    policy="auto",
    severity="high",
    is_claim=False,
    key=None,
    last_seen=None,
    item_status="relevant",
    **kw,
) -> RegionalIncident:
    key = key or f"src_{uuid.uuid4().hex[:8]}"
    config = {"username": "example_channel"} if connector.startswith("telegram") else None
    source = await make_regional_source(session, key, connector=connector, reliability=reliability, config=config)
    await make_profile(session, source, publication_policy=policy)
    last_seen = last_seen or NOW - dt.timedelta(minutes=5)
    values = {
        "title": "Masked headline naming Example Bank",
        "category": "ransomware",
        "severity": severity,
        "countries": ["UZ"],
        "sectors": ["banking"],
        "is_claim": is_claim,
        "confidence": Decimal("0.750"),
        "source_count": 1,
        "independent_source_count": 1,
        "summary_uz": "O'zbekistondagi bankka hujum qayd etildi.",
        "summary_source": "template",
        "first_seen_at": last_seen,
        "last_seen_at": last_seen,
    }
    values.update(kw)
    incident = RegionalIncident(**values)
    session.add(incident)
    await session.flush()
    await make_item(
        session,
        source,
        incident_id=incident.id,
        status=item_status,
        canonical_url=f"https://news.example/{key}",
        fetched_at=last_seen,
    )
    return incident


def mock_send(router: respx.MockRouter, token: str, *responses: httpx.Response) -> respx.Route:
    route = router.post(f"{API_BASE}/bot{token}/sendMessage")
    if responses:
        route.mock(side_effect=list(responses))
    else:
        counter = iter(range(100, 10_000))
        route.mock(
            side_effect=lambda request: httpx.Response(200, json={"ok": True, "result": {"message_id": next(counter)}})
        )
    return route


async def fresh(session, incident_id) -> RegionalIncident:
    return await session.get(RegionalIncident, incident_id, populate_existing=True)


async def run(now=NOW):
    return await sender.publish_due(now=now, sleep=no_sleep)


async def publications(session) -> list[RegionalPublication]:
    stmt = (
        select(RegionalPublication).order_by(RegionalPublication.created_at).execution_options(populate_existing=True)
    )
    return list((await session.execute(stmt)).scalars())


# --------------------------------------------------------------------------- the main path


@respx.mock
async def test_one_incident_gives_exactly_one_post(session):
    token = random_token()
    channel = await make_channel(session, token)
    incident = await make_incident(session)
    await set_publishing(session, True)
    await session.commit()
    route = mock_send(respx.mock, token)

    for _ in range(3):
        await run()
    rows = await publications(session)
    assert [(r.kind, r.status, r.channel_id, r.incident_id) for r in rows] == [
        ("post", "sent", channel.id, incident.id)
    ]
    assert rows[0].telegram_message_id == 100 and rows[0].decision == "auto"
    assert route.call_count == 1
    body = json.loads(route.calls.last.request.content)
    assert body["link_preview_options"] == {"is_disabled": True} and body["parse_mode"] == "HTML"
    assert "Example Bank" not in body["text"]  # the title is never posted; the victim is sector + country
    assert "#UZ #ransomware" in body["text"]
    refreshed = await fresh(session, incident.id)
    assert refreshed.publish_decision == "auto"


@respx.mock
async def test_publishing_disabled_sends_nothing_but_the_queue_still_works(session):
    token = random_token()
    await make_channel(session, token)
    auto = await make_incident(session)
    queued = await make_incident(session, connector="telegram_web", reliability="A", policy="auto")
    await session.commit()
    route = mock_send(respx.mock, token)

    result = await run()
    assert result["planned"] == {"skipped_disabled": 1}
    assert route.call_count == 0 and await publications(session) == []
    assert (await fresh(session, auto.id)).publish_decision == "auto"
    assert (await fresh(session, queued.id)).publish_decision == "review"

    # rows planned earlier stay unsent after publishing is switched off
    await set_publishing(session, True)
    session.add(RegionalPublication(incident_id=auto.id, channel_id=None, kind="post", status="pending"))
    await set_publishing(session, False)
    await session.commit()
    await run()
    assert route.call_count == 0


@respx.mock
async def test_telegram_items_are_only_published_after_review(session):
    token = random_token()
    await make_channel(session, token)
    incident = await make_incident(session, connector="telegram_mtproto", reliability="A", policy="auto")
    await set_publishing(session, True)
    await session.commit()
    route = mock_send(respx.mock, token)

    await run()
    assert route.call_count == 0
    incident = await fresh(session, incident.id)
    assert incident.publish_decision == "review"
    incident.publish_review = "approved"
    await session.commit()
    await run()
    assert route.call_count == 1


@respx.mock
async def test_ransomwarelive_items_are_never_published_even_when_approved(session):
    token = random_token()
    await make_channel(session, token)
    incident = await make_incident(session, connector="ransomwarelive", reliability="B", policy="never", is_claim=True)
    await set_publishing(session, True)
    incident.publish_review = "approved"
    await session.commit()
    route = mock_send(respx.mock, token)
    await run()
    assert route.call_count == 0 and await publications(session) == []
    assert (await fresh(session, incident.id)).publish_decision == "never"


@respx.mock
async def test_rejected_irrelevant_and_borderline_incidents_are_not_posted(session):
    token = random_token()
    await make_channel(session, token)
    rejected = await make_incident(session)
    rejected.publish_review = "rejected"
    await make_incident(session, review_status="irrelevant")
    await make_incident(session, item_status="needs_review")
    await set_publishing(session, True)
    await session.commit()
    route = mock_send(respx.mock, token)
    await run()
    assert route.call_count == 0


@respx.mock
async def test_backlog_before_enabling_and_alert_only_channels_are_skipped(session):
    token = random_token()
    await make_channel(session, token, regional_feed=False, name="Alerts only")
    await make_incident(session, last_seen=NOW - dt.timedelta(hours=2))
    await set_publishing(session, True, since=NOW - dt.timedelta(hours=1))
    await session.commit()
    route = mock_send(respx.mock, token)
    result = await run()
    assert result["planned"] == {"no_channel": 1}
    await make_channel(session, token, name="Feed")
    await session.commit()
    await run()
    assert route.call_count == 0  # last seen before publishing was enabled


# --------------------------------------------------------------------------- retries


@respx.mock
async def test_429_honours_retry_after_and_holds_the_chat(session, fake_redis):
    token = random_token()
    await make_channel(session, token)
    await make_incident(session)
    await set_publishing(session, True)
    await session.commit()
    route = mock_send(
        respx.mock,
        token,
        httpx.Response(
            429,
            json={
                "ok": False,
                "error_code": 429,
                "description": "Too Many Requests: retry after 37",
                "parameters": {"retry_after": 37},
            },
        ),
        httpx.Response(200, json={"ok": True, "result": {"message_id": 5}}),
    )
    await run()
    [row] = await publications(session)
    assert row.status == "retrying" and row.attempts == 1
    assert row.next_attempt_at == NOW + dt.timedelta(seconds=37)
    assert "429" in row.last_error
    assert 30_000 < await fake_redis.pttl(f"sentinel:regional:tg_chat:{CHAT}") <= 37_000
    await run(NOW + dt.timedelta(seconds=10))
    assert route.call_count == 1  # not due yet
    await fake_redis.flushall()
    await run(NOW + dt.timedelta(seconds=38))
    [row] = await publications(session)
    assert row.status == "sent" and row.telegram_message_id == 5 and route.call_count == 2


@respx.mock
async def test_dead_letter_after_max_attempts_with_a_sanitized_error(session, fake_redis, caplog):
    token = random_token()
    await make_channel(session, token)
    await make_incident(session)
    await set_publishing(session, True)
    await session.commit()
    caplog.set_level(logging.DEBUG)
    respx.post(f"{API_BASE}/bot{token}/sendMessage").mock(
        side_effect=httpx.ConnectError(f"connection refused for {API_BASE}/bot{token}/sendMessage")
    )
    now = NOW
    for _ in range(MAX_ATTEMPTS + 2):
        await fake_redis.flushall()
        await run(now)
        now += dt.timedelta(hours=3)
    [row] = await publications(session)
    assert row.status == "dead" and row.attempts == MAX_ATTEMPTS
    key = token.split(":")[1]
    assert key not in row.last_error and token not in row.last_error
    for record in caplog.records:
        assert key not in record.getMessage() and key not in str(record.__dict__)


async def test_throttle_spaces_messages_per_chat(fake_redis):
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)
        await fake_redis.delete(f"sentinel:regional:tg_chat:{CHAT}")

    assert await THROTTLE(CHAT, sleep=sleep) is True
    assert await THROTTLE(CHAT, sleep=sleep) is True
    assert len(waits) == 1 and 0 < waits[0] <= 1.0
    await fake_redis.set(f"sentinel:regional:tg_chat:{CHAT}", "1", px=60_000)
    assert await THROTTLE(CHAT, sleep=no_sleep) is False


# --------------------------------------------------------------------------- updates


@respx.mock
async def test_significant_update_is_a_reply_to_the_post(session):
    token = random_token()
    await make_channel(session, token)
    incident = await make_incident(
        session, severity="high", is_claim=True, reliability="A", independent_source_count=2, source_count=2
    )
    await set_publishing(session, True)
    await session.commit()
    route = mock_send(respx.mock, token)
    await run()
    await run()
    assert route.call_count == 1
    incident = await fresh(session, incident.id)
    incident.severity = "critical"
    await session.commit()
    await run()
    await run()
    rows = await publications(session)
    assert [(r.kind, r.status) for r in rows] == [("post", "sent"), ("update", "sent")]
    assert rows[1].reply_to_message_id == rows[0].telegram_message_id
    body = json.loads(route.calls.last.request.content)
    assert body["reply_parameters"]["message_id"] == rows[0].telegram_message_id
    assert "Yangilanish" in body["text"]


@respx.mock
async def test_update_of_a_reviewed_incident_goes_back_to_review(session):
    token = random_token()
    await make_channel(session, token)
    incident = await make_incident(session, connector="telegram_web", policy="review")
    incident.publish_review = "approved"
    await set_publishing(session, True)
    await session.commit()
    route = mock_send(respx.mock, token)
    await run()
    assert route.call_count == 1
    incident = await fresh(session, incident.id)
    incident.severity = "critical"
    await session.commit()
    await run()
    assert (await fresh(session, incident.id)).publish_review is None
    assert route.call_count == 1


# --------------------------------------------------------------------------- isolation from alerting


@respx.mock
async def test_nothing_is_written_to_alerts_or_notifications(session):
    token = random_token()
    await make_channel(session, token)
    await make_incident(session, severity="critical")
    await make_incident(session, severity="low", last_seen=NOW - dt.timedelta(hours=3))
    await set_publishing(session, True)
    await session.commit()
    mock_send(respx.mock, token)
    await run()
    await digest.run_digest(now=NOW, sleep=no_sleep)
    assert await session.scalar(select(func.count()).select_from(Alert)) == 0
    assert await session.scalar(select(func.count()).select_from(Notification)) == 0
    assert await session.scalar(select(func.count()).select_from(RegionalPublication)) == 2


# --------------------------------------------------------------------------- digest


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        (dt.datetime(2026, 12, 6, 3, 59, tzinfo=dt.UTC), None),  # 08:59 Tashkent
        (dt.datetime(2026, 12, 6, 4, 0, tzinfo=dt.UTC), dt.date(2026, 12, 6)),  # 09:00 Tashkent
        (dt.datetime(2026, 12, 5, 22, 0, tzinfo=dt.UTC), None),  # 03:00 on the 6th
    ],
)
def test_digest_time_uses_the_configured_zone(now, expected):
    moment = digest.digest_moment(now, {"time": "09:00", "timezone": "Asia/Tashkent", "enabled": True})
    assert (moment[0] if moment else None) == expected
    assert digest.digest_moment(now, {"time": "09:00", "timezone": "Asia/Tashkent", "enabled": False}) is None


@respx.mock
async def test_digest_is_sent_once_per_date_with_only_lower_severity_incidents(session):
    token = random_token()
    await make_channel(session, token)
    low = await make_incident(session, severity="medium", last_seen=NOW - dt.timedelta(hours=3))
    await make_incident(session, severity="high", last_seen=NOW - dt.timedelta(hours=3))  # an immediate post
    await make_incident(session, severity="low", last_seen=NOW - dt.timedelta(hours=1))  # after today's 09:00
    await make_incident(session, severity="low", connector="telegram_web")  # review: not in the digest
    await set_publishing(session, True)
    await session.commit()
    route = mock_send(respx.mock, token)

    early = dt.datetime(2026, 12, 6, 3, 0, tzinfo=dt.UTC)
    assert (await digest.run_digest(now=early, sleep=no_sleep)) == {"skipped": "not_due"}
    result = await digest.run_digest(now=NOW, sleep=no_sleep)
    assert result["planned"] == 1 and result["incidents"] == 1 and result["date"] == "2026-12-06"
    for later in (NOW, NOW + dt.timedelta(hours=5)):
        assert (await digest.run_digest(now=later, sleep=no_sleep))["skipped"] == "already_planned"
    [row] = [r for r in await publications(session) if r.kind == "digest"]
    assert row.status == "sent" and row.digest_date == dt.date(2026, 12, 6)
    assert row.snapshot == {"incident_ids": [str(low.id)]}
    assert route.call_count == 1
    assert "Kunlik dayjest — 2026-12-06" in json.loads(route.calls.last.request.content)["text"]


async def test_digest_does_nothing_while_publishing_is_off_or_empty(session):
    await make_channel(session, random_token())
    await session.commit()
    assert (await digest.run_digest(now=NOW)) == {"skipped": "publishing_disabled"}
    await set_publishing(session, True)
    await session.commit()
    assert (await digest.run_digest(now=NOW))["skipped"] == "empty"


# --------------------------------------------------------------------------- retention


async def test_purge_removes_old_publications_only(session):
    old = RegionalPublication(kind="post", status="sent", created_at=dt.datetime.now(dt.UTC) - dt.timedelta(days=800))
    fresh = RegionalPublication(kind="post", status="sent")
    session.add_all([old, fresh])
    await session.commit()
    counts = await purge_expired(session)
    await session.commit()
    assert counts["regional_publications"] == 1
    assert [r.id for r in await publications(session)] == [fresh.id]
