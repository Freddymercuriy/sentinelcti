"""Publication flow on the test database: policy -> plan -> send, digest, retries, and the safety rules.

The Telegram Bot API is mocked with respx; no request reaches Telegram. Tokens are random per test.
"""

from __future__ import annotations

import datetime as dt
import json
import logging

import httpx
import pytest
import respx
from sqlalchemy import func, select

from app.core.privacy import purge_expired
from app.models import Alert, EventOutbox, FeedSource, Notification, RegionalIncident, RegionalItem, RegionalSettings
from app.models.regional import RegionalPublication
from app.outputs.channels.telegram import API_BASE
from app.outputs.delivery import MAX_ATTEMPTS
from app.regional.pipeline.summary import template_summary
from app.regional.publish import digest, sender
from tests.helpers.regional_factories import make_item
from tests.helpers.regional_publish_factories import (
    CHAT,
    NOW,
    make_channel,
    make_incident,
    random_token,
    set_publishing,
)


async def no_sleep(_seconds: float) -> None:
    return None


THROTTLE = sender.throttle_chat


@pytest.fixture(autouse=True)
def _redis(fake_redis, monkeypatch):
    async def free(chat_id, *, sleep=no_sleep):
        return True

    monkeypatch.setattr(sender, "throttle_chat", free)  # spacing is tested on its own (test_throttle_...)
    return fake_redis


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


def sent_texts(route: respx.Route) -> list[str]:
    return [json.loads(call.request.content)["text"] for call in route.calls]


def template_for(incident: RegionalIncident) -> str:
    return template_summary(
        category=incident.category,
        severity=incident.severity,
        countries=incident.countries,
        cves=incident.cves,
        is_claim=incident.is_claim,
        sources=incident.source_count,
        global_critical=incident.global_critical,
    )


async def opt_in_llm_summaries(session) -> None:
    row = await session.get(RegionalSettings, 1)
    row.publishing = {**row.publishing, "auto_llm_summary": True}
    await session.flush()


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
    incident = await make_incident(session, last_seen=NOW - dt.timedelta(hours=2))
    await set_publishing(session, True, since=NOW - dt.timedelta(hours=1))
    await session.commit()
    route = mock_send(respx.mock, token)
    result = await run()
    assert result["planned"] == {"no_channel": 1}
    await make_channel(session, token, name="Feed")
    await session.commit()
    await run()
    assert route.call_count == 0  # last seen before publishing was enabled

    # an analyst's approval is explicit consent: the incident is posted (it is still within the 72 h window)
    incident = await fresh(session, incident.id)
    incident.publish_review, incident.publish_reviewed_at = "approved", NOW
    await session.commit()
    await run()
    assert route.call_count == 1


# --------------------------------------------------------------------------- summaries


@respx.mock
async def test_unreviewed_posts_use_the_template_unless_approved_written_by_an_analyst_or_opted_in(session):
    token = random_token()
    await make_channel(session, token)
    unreviewed = await make_incident(session, summary_uz="LLM matni: tekshirilmagan xulosa.", summary_source="llm")
    await make_incident(session, summary_uz="Tahlilchi matni: tekshirilgan xulosa.", summary_source="analyst")
    await make_incident(
        session, summary_uz="LLM matni: tasdiqlangan xulosa.", summary_source="llm", publish_review="approved"
    )
    await set_publishing(session, True)
    await session.commit()
    route = mock_send(respx.mock, token)
    await run()
    texts = "\n".join(sent_texts(route))
    assert route.call_count == 3
    assert "tekshirilmagan xulosa" not in texts and template_for(unreviewed) in texts  # unreviewed: the template
    assert "Tahlilchi matni: tekshirilgan xulosa." in texts  # an analyst's text: always
    assert "LLM matni: tasdiqlangan xulosa." in texts  # approved by an analyst

    await opt_in_llm_summaries(session)  # the admin opt-in: unreviewed posts may carry the LLM summary
    await make_incident(session, summary_uz="LLM matni: avtomatik xulosa.", summary_source="llm")
    await session.commit()
    await run()
    assert route.call_count == 4 and "LLM matni: avtomatik xulosa." in sent_texts(route)[-1]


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


# --------------------------------------------------------------------------- items published (RG-03c)


async def items_of(session, incident_id) -> list[RegionalItem]:
    stmt = (
        select(RegionalItem)
        .where(RegionalItem.incident_id == incident_id)
        .order_by(RegionalItem.fetched_at, RegionalItem.id)
        .execution_options(populate_existing=True)
    )
    return list((await session.execute(stmt)).scalars())


async def add_item(session, incident: RegionalIncident, status: str, minutes_ago: int = 2) -> RegionalItem:
    """Another item of the incident's source (no new source, so the publication decision does not change)."""
    first = (await items_of(session, incident.id))[0]
    source = await session.get(FeedSource, first.source_id)
    return await make_item(
        session, source, incident_id=incident.id, status=status, fetched_at=NOW - dt.timedelta(minutes=minutes_ago)
    )


async def item_published_events(session) -> list[EventOutbox]:
    stmt = select(EventOutbox).where(EventOutbox.event_type == "regional.item_published").order_by(EventOutbox.id)
    return list((await session.execute(stmt)).scalars())


@respx.mock
async def test_a_sent_post_marks_the_relevant_items_published_with_ids_only_events(session):
    token = random_token()
    await make_channel(session, token)
    incident = await make_incident(session)
    waiting = await add_item(session, incident, "needs_review")
    await set_publishing(session, True)
    await session.commit()
    mock_send(respx.mock, token)

    await run()
    await run()
    [post] = await publications(session)
    assert (post.kind, post.status) == ("post", "sent")
    statuses = {item.id: item.status for item in await items_of(session, incident.id)}
    assert statuses.pop(waiting.id) == "needs_review"  # waiting for an analyst: left alone
    [(published_id, status)] = statuses.items()
    assert status == "published"
    [event] = await item_published_events(session)  # once: the second run sends nothing and marks nothing
    assert (event.entity_type, event.entity_id) == ("regional_item", str(published_id))
    assert event.payload == {
        "item_id": str(published_id),
        "incident_id": str(incident.id),
        "publication_id": str(post.id),
    }


@respx.mock
async def test_items_stay_relevant_until_the_post_is_sent(session):
    token = random_token()
    await make_channel(session, token)
    incident = await make_incident(session)
    await set_publishing(session, True)
    await session.commit()
    mock_send(
        respx.mock,
        token,
        httpx.Response(400, json={"ok": False, "error_code": 400, "description": "Bad Request: chat not found"}),
    )
    await run()
    [post] = await publications(session)
    assert post.status != "sent"
    assert [item.status for item in await items_of(session, incident.id)] == ["relevant"]
    assert await item_published_events(session) == []


@respx.mock
async def test_an_update_publishes_the_items_that_joined_after_the_post(session):
    token = random_token()
    await make_channel(session, token)
    incident = await make_incident(session, severity="high")
    await set_publishing(session, True)
    await session.commit()
    mock_send(respx.mock, token)
    await run()
    late = await add_item(session, incident, "relevant", minutes_ago=1)
    incident = await fresh(session, incident.id)
    incident.severity = "critical"
    await session.commit()
    await run()
    rows = await publications(session)
    assert [(r.kind, r.status) for r in rows] == [("post", "sent"), ("update", "sent")]
    assert [item.status for item in await items_of(session, incident.id)] == ["published", "published"]
    events = await item_published_events(session)
    assert [(e.payload["item_id"], e.payload["publication_id"]) for e in events][-1] == (str(late.id), str(rows[1].id))
    assert len(events) == 2


@respx.mock
async def test_a_digest_does_not_mark_items(session):
    token = random_token()
    await make_channel(session, token)
    low = await make_incident(session, severity="medium", last_seen=NOW - dt.timedelta(hours=3))
    await set_publishing(session, True)
    await session.commit()
    mock_send(respx.mock, token)
    result = await digest.run_digest(now=NOW, sleep=no_sleep)
    assert result["planned"] == 1
    [row] = await publications(session)
    assert (row.kind, row.status) == ("digest", "sent")
    assert [item.status for item in await items_of(session, low.id)] == ["relevant"]
    assert await item_published_events(session) == []


@respx.mock
async def test_a_failure_while_marking_items_never_undoes_the_sent_status(session, monkeypatch, caplog):
    token = random_token()
    await make_channel(session, token)
    incident = await make_incident(session)
    await set_publishing(session, True)
    await session.commit()
    route = mock_send(respx.mock, token)

    async def broken(*args, **kwargs):
        raise RuntimeError("outbox unavailable")

    monkeypatch.setattr(sender, "emit", broken)
    caplog.set_level(logging.WARNING)
    await run()
    await run()
    [post] = await publications(session)
    assert post.status == "sent" and route.call_count == 1  # recorded as sent, so never sent twice
    assert [item.status for item in await items_of(session, incident.id)] == ["relevant"]  # savepoint rolled back
    assert await item_published_events(session) == []
    assert any(r.getMessage() == "regional items not marked published" for r in caplog.records)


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


@respx.mock
async def test_digest_counts_an_approval_as_activity_within_the_window(session):
    token = random_token()
    await make_channel(session, token)
    # last seen before the digest window (24 h) and before publishing was switched on; approved this morning
    approved = await make_incident(
        session, severity="low", connector="telegram_web", last_seen=NOW - dt.timedelta(hours=40)
    )
    approved.publish_review, approved.publish_reviewed_at = "approved", NOW - dt.timedelta(hours=4)
    stale = await make_incident(
        session, severity="low", connector="telegram_web", last_seen=NOW - dt.timedelta(hours=80)
    )
    stale.publish_review, stale.publish_reviewed_at = "approved", NOW - dt.timedelta(hours=4)  # outside 72 h
    await make_incident(session, severity="low", last_seen=NOW - dt.timedelta(hours=40))  # not approved: too old
    await set_publishing(session, True, since=NOW - dt.timedelta(hours=10))
    await session.commit()
    route = mock_send(respx.mock, token)
    result = await digest.run_digest(now=NOW, sleep=no_sleep)
    assert result["incidents"] == 1 and route.call_count == 1
    [row] = [r for r in await publications(session) if r.kind == "digest"]
    assert row.snapshot == {"incident_ids": [str(approved.id)]}


@pytest.mark.parametrize(
    ("mode", "llm_text_expected"), [("unreviewed", False), ("opt_in", True), ("approved", True), ("analyst", True)]
)
@respx.mock
async def test_digest_summaries_follow_the_post_rule(session, mode, llm_text_expected):
    token = random_token()
    await make_channel(session, token)
    extra = {"publish_review": "approved", "publish_reviewed_at": NOW - dt.timedelta(hours=4)}
    incident = await make_incident(
        session,
        severity="medium",
        last_seen=NOW - dt.timedelta(hours=3),
        summary_uz="Kunlik xulosa matni.",
        summary_source="analyst" if mode == "analyst" else "llm",
        **(extra if mode == "approved" else {}),
    )
    await set_publishing(session, True)
    if mode == "opt_in":
        await opt_in_llm_summaries(session)
    await session.commit()
    route = mock_send(respx.mock, token)
    assert (await digest.run_digest(now=NOW, sleep=no_sleep))["incidents"] == 1
    [text] = sent_texts(route)
    assert ("Kunlik xulosa matni." in text) is llm_text_expected
    assert (template_for(incident)[:60] in text) is not llm_text_expected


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
