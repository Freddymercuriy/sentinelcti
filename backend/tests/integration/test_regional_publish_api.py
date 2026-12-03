"""Publication API: review queue, approve / reject / edit-summary (regional:review, audited), the publication log
(regional:read), the publishing switch (regional:configure, audited, off by default), Telegram channels through
``/channels`` (save-time Bot API checks mocked with respx) and that the bot token never reaches a response or the
audit log."""

from __future__ import annotations

import datetime as dt
import json

import httpx
import respx
from sqlalchemy import select

from app.models import AuditLog, NotificationChannel, RegionalIncident
from app.models.regional import RegionalPublication
from app.outputs.channels.telegram import API_BASE
from app.regional.publish import sender
from tests.helpers.regional_publish_factories import (
    CHAT,
    NOW,
    make_channel,
    make_incident,
    random_token,
    set_publishing,
)

ME = {"id": 7000000001, "is_bot": True, "first_name": "Feed", "username": "example_feed_bot"}


def recent(**delta: float) -> dt.datetime:
    """The API uses the real clock (the 72 h publication window), so these incidents are seen "just now"."""
    return dt.datetime.now(dt.UTC) - dt.timedelta(minutes=5) - dt.timedelta(**delta)


async def seen_incident(session, **kw):
    return await make_incident(session, last_seen=kw.pop("last_seen", None) or recent(), **kw)


async def evaluate(session) -> None:
    await sender.evaluate(session, dt.datetime.now(dt.UTC))
    await session.commit()


async def audit_rows(session, action: str) -> list[AuditLog]:
    return list(
        (await session.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))).scalars()
    )


async def test_review_queue_lists_only_review_decisions_with_a_preview(make_client, session):
    queued = await seen_incident(
        session,
        connector="telegram_web",
        policy="auto",
        claimed_victim="Example Bank",
        summary_uz="LLM matni: navbatdagi xulosa.",
        summary_source="llm",
    )
    await seen_incident(session)  # auto: not in the queue
    await seen_incident(session, connector="ransomwarelive", policy="never")  # never: not in the queue
    await session.commit()
    await evaluate(session)

    viewer = await make_client("viewer")
    assert (await viewer.get("/api/v1/regional/review")).status_code == 403
    analyst = await make_client("analyst")
    resp = await analyst.get("/api/v1/regional/review")
    assert resp.status_code == 200
    [item] = resp.json()["items"]
    assert item["id"] == str(queued.id) and item["publish_decision"] == "review" and item["telegram"] is True
    assert item["pending_kind"] == "post" and item["claimed_victim"] == "Example Bank"
    assert "#UZ #ransomware" in item["preview"] and "Example Bank" not in item["preview"]
    assert "<b>" not in item["preview"]
    # the preview is what an approval publishes: an approved incident may carry its LLM summary
    assert "LLM matni: navbatdagi xulosa." in item["preview"]


async def test_approve_reject_and_never(make_client, session):
    incident = await seen_incident(session, connector="telegram_web", policy="auto", claimed_victim="Example Bank")
    never = await seen_incident(session, connector="ransomwarelive", policy="never")
    await session.commit()
    viewer = await make_client("viewer")
    analyst = await make_client("analyst")
    url = f"/api/v1/regional/incidents/{incident.id}"
    assert (await viewer.post(f"{url}/publish", json={})).status_code == 403
    assert (await analyst.post(f"{url}/publish", json={"x": 1})).status_code == 422

    resp = await analyst.post(f"{url}/publish", json={"note": "Checked", "victim_disclosure": "named"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["publish_review"] == "approved" and body["publish_decision"] == "review"
    assert body["victim_disclosure"] == "named"
    assert body["publishing_enabled"] is False and body["scheduled"] == "held"
    [row] = await audit_rows(session, "regional.incident.publish_approve")
    assert row.details["victim_disclosure"] == "named" and row.target_id == str(incident.id)

    resp = await analyst.post(f"/api/v1/regional/incidents/{never.id}/publish", json={})
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "publication_never"

    resp = await analyst.post(f"{url}/reject", json={"note": "Not for the channel"})
    assert (
        resp.status_code == 200 and resp.json()["publish_review"] == "rejected" and resp.json()["scheduled"] == "none"
    )
    assert len(await audit_rows(session, "regional.incident.publish_reject")) == 1
    assert (
        await analyst.post("/api/v1/regional/incidents/00000000-0000-0000-0000-000000000000/reject", json={})
    ).status_code == 404


async def test_approval_schedules_post_or_digest_when_publishing_is_on(make_client, session):
    high = await seen_incident(session, connector="telegram_web", policy="auto", severity="high")
    low = await seen_incident(session, connector="telegram_web", policy="auto", severity="medium")
    old = await seen_incident(session, connector="telegram_web", policy="auto", last_seen=recent(hours=73))
    await set_publishing(session, True)
    await session.commit()
    analyst = await make_client("analyst")

    def approve(target):
        return analyst.post(f"/api/v1/regional/incidents/{target.id}/publish", json={})

    assert (await approve(high)).json()["scheduled"] == "held"  # publishing is on, but no feed channel yet
    await make_channel(session, random_token())
    await session.commit()
    assert (await approve(high)).json()["scheduled"] == "post"
    assert (await approve(low)).json()["scheduled"] == "digest"
    assert (await approve(old)).json()["scheduled"] == "none"  # outside the 72 h publication window
    settings = (await analyst.get("/api/v1/regional/settings")).json()
    admin = await make_client("admin")
    body = {k: v for k, v in settings.items() if k not in ("updated_by", "updated_at", "publishing", "media")}
    body["llm"] = {k: v for k, v in body["llm"].items() if k != "telegram_legal_ref"}
    body["digest"]["enabled"] = False
    assert (await admin.put("/api/v1/regional/settings", json=body)).status_code == 200
    assert (await approve(low)).json()["scheduled"] == "none"  # below the immediate threshold, digest off


async def test_edit_summary_is_masked_audited_and_kept_as_analyst_text(make_client, session):
    incident = await seen_incident(session)
    await session.commit()
    analyst = await make_client("analyst")
    url = f"/api/v1/regional/incidents/{incident.id}/edit-summary"
    assert (await analyst.post(url, json={"summary_uz": "short"})).status_code == 422
    assert (await analyst.post(url, json={"summary_uz": "x\x00" * 10})).status_code == 422
    text = "Bankka hujum qayd etildi. Aloqa: soc.lead@example.com, tafsilotlar keyinroq."
    resp = await analyst.post(url, json={"summary_uz": text})
    assert resp.status_code == 200
    body = resp.json()
    assert body["summary_source"] == "analyst" and "soc.lead@example.com" not in body["summary_uz"]
    [row] = await audit_rows(session, "regional.incident.edit_summary")
    assert "summary_uz" not in row.details and row.details["length"] == len(body["summary_uz"])
    stored = await session.get(RegionalIncident, incident.id, populate_existing=True)
    assert stored.summary_source == "analyst"


async def test_publication_log(make_client, session):
    token = random_token()
    channel = await make_channel(session, token)
    incident = await seen_incident(session)
    session.add_all(
        [
            RegionalPublication(incident_id=incident.id, channel_id=channel.id, kind="post", status="sent",
                                telegram_message_id=10, decision="auto"),
            RegionalPublication(channel_id=channel.id, kind="digest", status="dead", digest_date=NOW.date(),
                                snapshot={"incident_ids": ["a", "b"]}, last_error="DeliveryError: timeout"),
        ]
    )  # fmt: skip
    await session.commit()
    viewer = await make_client("viewer")
    resp = await viewer.get("/api/v1/regional/publications")
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert {(i["kind"], i["status"], i["incident_count"], i["channel_name"]) for i in items} == {
        ("post", "sent", 1, "Feed"),
        ("digest", "dead", 2, "Feed"),
    }
    resp = await viewer.get("/api/v1/regional/publications", params={"status": "dead", "limit": 1})
    assert [i["kind"] for i in resp.json()["items"]] == ["digest"]
    assert (await viewer.get("/api/v1/regional/publications", params={"kind": "bogus"})).status_code == 422
    assert token not in resp.text


async def test_publishing_switch_is_off_by_default_admin_only_and_audited(make_client, session):
    analyst = await make_client("analyst")
    settings = (await analyst.get("/api/v1/regional/settings")).json()
    assert settings["publishing"] == {"enabled": False, "enabled_at": None, "auto_llm_summary": False}
    assert (await analyst.put("/api/v1/regional/settings/publishing", json={"enabled": True})).status_code == 403
    admin = await make_client("admin")
    assert (await admin.put("/api/v1/regional/settings/publishing", json={"enabled": "maybe"})).status_code == 422
    resp = await admin.put("/api/v1/regional/settings/publishing", json={"enabled": True})
    assert resp.status_code == 200 and resp.json()["publishing"]["enabled"] is True
    assert resp.json()["publishing"]["enabled_at"] is not None
    await admin.put("/api/v1/regional/settings/publishing", json={"enabled": True})  # no change, no audit row
    resp = await admin.put("/api/v1/regional/settings/publishing", json={"enabled": False})
    assert resp.json()["publishing"]["enabled"] is False
    rows = await audit_rows(session, "regional.settings.publishing")
    assert [r.details["enabled"] for r in rows] == [True, False]

    # the LLM-summary opt-in: off by default, admin only, kept when omitted, audited, never moves enabled_at
    url = "/api/v1/regional/settings/publishing"
    assert (await analyst.put(url, json={"enabled": False, "auto_llm_summary": True})).status_code == 403
    assert (await admin.put(url, json={"enabled": False, "auto_llm_summary": "maybe"})).status_code == 422
    enabled_at = (await admin.get("/api/v1/regional/settings")).json()["publishing"]["enabled_at"]
    resp = await admin.put(url, json={"enabled": False, "auto_llm_summary": True})
    assert resp.json()["publishing"] == {"enabled": False, "enabled_at": enabled_at, "auto_llm_summary": True}
    resp = await admin.put(url, json={"enabled": True})
    assert resp.json()["publishing"]["auto_llm_summary"] is True
    enabled_at = resp.json()["publishing"]["enabled_at"]
    resp = await admin.put(url, json={"enabled": True, "auto_llm_summary": None})  # null keeps it: no change
    assert resp.json()["publishing"]["auto_llm_summary"] is True
    resp = await admin.put(url, json={"enabled": True, "auto_llm_summary": False})
    assert resp.json()["publishing"] == {"enabled": True, "enabled_at": enabled_at, "auto_llm_summary": False}
    assert (await analyst.get("/api/v1/regional/settings")).json()["publishing"]["auto_llm_summary"] is False
    rows = await audit_rows(session, "regional.settings.publishing")
    assert [(r.details["changed"], r.details["auto_llm_summary"]) for r in rows[2:]] == [
        (["auto_llm_summary"], True),
        (["enabled"], True),
        (["auto_llm_summary"], False),
    ]
    # the full settings PUT never touches the switch
    body = {k: v for k, v in (await admin.get("/api/v1/regional/settings")).json().items()
            if k not in ("updated_by", "updated_at", "publishing")}  # fmt: skip
    body["llm"] = {k: v for k, v in body["llm"].items() if k != "telegram_legal_ref"}
    assert (
        await admin.put("/api/v1/regional/settings", json=body | {"publishing": {"enabled": True}})
    ).status_code == 422


@respx.mock
async def test_telegram_channel_through_the_channels_api_never_leaks_the_token(make_client, session):
    token = random_token()
    key = token.split(":")[1]
    base = f"{API_BASE}/bot{token}"
    respx.post(f"{base}/getMe").mock(return_value=httpx.Response(200, json={"ok": True, "result": ME}))
    get_chat = respx.post(f"{base}/getChat").mock(
        return_value=httpx.Response(
            400, json={"ok": False, "error_code": 400, "description": "Bad Request: chat not found"}
        )
    )
    admin = await make_client("admin")
    payload = {"type": "telegram", "name": "Feed", "enabled": False, "config": {"chat_id": CHAT, "regional_feed": True}}
    resp = await admin.post("/api/v1/channels", json=payload | {"secret": token})
    assert resp.status_code == 422 and "chat not found" in resp.text
    responses = [resp.text]

    get_chat.mock(
        return_value=httpx.Response(200, json={"ok": True, "result": {"id": -1001, "type": "channel", "title": "F"}})
    )
    respx.post(f"{base}/getChatMember").mock(
        return_value=httpx.Response(
            200, json={"ok": True, "result": {"status": "administrator", "user": ME, "can_post_messages": True}}
        )
    )
    resp = await admin.post("/api/v1/channels", json=payload | {"secret": token})
    assert resp.status_code == 201, resp.text
    channel_id = resp.json()["id"]
    assert resp.json()["has_secret"] is True and resp.json()["config"] == {"chat_id": CHAT, "regional_feed": True}
    responses.append(resp.text)
    respx.post(f"{base}/sendMessage").mock(
        return_value=httpx.Response(403, json={"ok": False, "error_code": 403, "description": f"Forbidden: bot{token}"})
    )
    resp = await admin.post(f"/api/v1/channels/{channel_id}/test")
    assert resp.status_code == 200 and resp.json()["ok"] is False
    responses += [resp.text, (await admin.get("/api/v1/channels")).text]
    stored = await session.get(NotificationChannel, channel_id)
    assert key not in json.dumps(stored.config) and key not in (stored.secret_ciphertext or "")
    audit = [json.dumps(r.details) for r in (await session.execute(select(AuditLog))).scalars()]
    for text in responses + audit:
        assert key not in text and token not in text
