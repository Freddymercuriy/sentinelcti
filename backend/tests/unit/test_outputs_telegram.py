"""Telegram channel: save-time checks (getMe, getChat, getChatMember -> can_post_messages) with precise errors,
sendMessage payload, and that the bot token never leaks (exceptions, logs, redact_url). The Bot API is mocked with
respx (no request reaches Telegram); response shapes follow core.telegram.org/bots/api (Bot API 10.5)."""

from __future__ import annotations

import json
import logging
import secrets

import httpx
import pytest
import respx

from app.core.http import redact_url
from app.outputs import channels
from app.outputs.channels import ChannelConfigError, DeliveryError
from app.outputs.channels.telegram import API_BASE, TelegramApiError, TelegramChannel, call_api
from app.outputs.sanitize import sanitize_error
from tests.helpers.outputs_factories import sample_message

CHAT = "@example_channel"
BOT_ID = 7000000001


def random_token() -> str:
    return f"{secrets.randbelow(10**9) + 10**9}:{secrets.token_urlsafe(30)[:35]}"


def ok(result) -> httpx.Response:
    return httpx.Response(200, json={"ok": True, "result": result})


def err(status: int, description: str, **params) -> httpx.Response:
    body = {"ok": False, "error_code": status, "description": description}
    if params:
        body["parameters"] = params
    return httpx.Response(status, json=body)


ME = {"id": BOT_ID, "is_bot": True, "first_name": "Sentinel feed", "username": "example_feed_bot"}
CHANNEL = {"id": -1001234567890, "type": "channel", "title": "Example feed", "username": "example_channel"}
ADMIN = {
    "status": "administrator",
    "user": ME,
    "can_be_edited": False,
    "is_anonymous": False,
    "can_manage_chat": False,
    "can_delete_messages": False,
    "can_manage_video_chats": False,
    "can_restrict_members": False,
    "can_promote_members": False,
    "can_change_info": False,
    "can_invite_users": False,
    "can_post_stories": False,
    "can_edit_stories": False,
    "can_delete_stories": False,
    "can_post_messages": True,
}


def mock_api(router: respx.MockRouter, token: str, **responses: httpx.Response) -> dict[str, respx.Route]:
    defaults = {"getMe": ok(ME), "getChat": ok(CHANNEL), "getChatMember": ok(ADMIN)}
    defaults.update(responses)
    return {m: router.post(f"{API_BASE}/bot{token}/{m}").mock(return_value=r) for m, r in defaults.items()}


async def validate(token: str, config: dict | None = None):
    return await channels.channel_class("telegram").validate_config(config or {"chat_id": CHAT}, token)


@respx.mock
async def test_valid_admin_bot_is_accepted_and_the_checks_use_the_bot_id():
    token = random_token()
    routes = mock_api(respx.mock, token)
    assert await validate(token, {"chat_id": CHAT, "regional_feed": True}) == {"chat_id": CHAT, "regional_feed": True}
    member_call = json.loads(routes["getChatMember"].calls.last.request.content)
    assert member_call == {"chat_id": CHAT, "user_id": BOT_ID}
    assert json.loads(routes["getChat"].calls.last.request.content) == {"chat_id": CHAT}


@pytest.mark.parametrize(
    ("responses", "message"),
    [
        ({"getMe": err(401, "Unauthorized")}, "rejected the bot token"),
        ({"getChat": err(400, "Bad Request: chat not found")}, "chat not found"),
        ({"getChat": err(403, "Forbidden: bot is not a member of the channel chat")}, "not a member"),
        ({"getChat": ok({**CHANNEL, "type": "supergroup"})}, "must be a Telegram channel"),
        ({"getChatMember": ok({"status": "member", "user": ME})}, "not an administrator"),
        ({"getChatMember": ok({"status": "left", "user": ME})}, "not an administrator"),
        ({"getChatMember": ok({**ADMIN, "can_post_messages": False})}, "cannot post"),
        ({"getChatMember": ok({k: v for k, v in ADMIN.items() if k != "can_post_messages"})}, "cannot post"),
        ({"getMe": httpx.Response(502, text="<html>bad gateway</html>")}, "without a JSON body"),
    ],
)
@respx.mock
async def test_precise_errors(responses, message):
    token = random_token()
    mock_api(respx.mock, token, **responses)
    with pytest.raises(ChannelConfigError) as exc:
        await validate(token)
    assert message in str(exc.value)
    assert token not in str(exc.value) and token.split(":")[1] not in str(exc.value)


@pytest.mark.parametrize(
    "config", [{}, {"chat_id": "example"}, {"chat_id": "@ab"}, {"chat_id": "12345"}, {"chat_id": CHAT, "x": 1}]
)
async def test_config_validation(config):
    with pytest.raises(ChannelConfigError):
        await validate(random_token(), config)


@pytest.mark.parametrize("secret", [None, "not-a-token", "123:short", "abc:" + "x" * 40])
async def test_secret_must_be_a_bot_token(secret):
    with pytest.raises(ChannelConfigError):
        await channels.channel_class("telegram").validate_config({"chat_id": CHAT}, secret)


@respx.mock
async def test_send_text_payload_reply_and_preview_disabled():
    token = random_token()
    route = respx.post(f"{API_BASE}/bot{token}/sendMessage").mock(return_value=ok({"message_id": 42, "chat": CHANNEL}))
    channel = TelegramChannel({"chat_id": CHAT}, token)
    assert await channel.send_text("<b>x</b>", reply_to=7) == 42
    body = json.loads(route.calls.last.request.content)
    assert body == {
        "chat_id": CHAT,
        "text": "<b>x</b>",
        "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": True},
        "reply_parameters": {"message_id": 7, "allow_sending_without_reply": True},
    }


@respx.mock
async def test_alert_send_uses_html_and_raises_on_errors():
    token = random_token()
    route = respx.post(f"{API_BASE}/bot{token}/sendMessage").mock(return_value=ok({"message_id": 1}))
    await TelegramChannel({"chat_id": CHAT}, token).send(sample_message())
    assert json.loads(route.calls.last.request.content)["parse_mode"] == "HTML"
    route.mock(return_value=err(429, "Too Many Requests: retry after 17", retry_after=17))
    with pytest.raises(TelegramApiError) as exc:
        await TelegramChannel({"chat_id": CHAT}, token).send(sample_message())
    assert exc.value.retry_after == 17 and exc.value.error_code == 429


@respx.mock
async def test_channel_test_checks_the_bot_before_sending():
    token = random_token()
    routes = mock_api(respx.mock, token, getChatMember=ok({"status": "member", "user": ME}))
    send = respx.post(f"{API_BASE}/bot{token}/sendMessage").mock(return_value=ok({"message_id": 5}))
    channel = TelegramChannel({"chat_id": CHAT}, token)
    with pytest.raises(ChannelConfigError, match="not an administrator"):
        await channel.send_test(sample_message())
    assert send.call_count == 0
    routes["getChatMember"].mock(return_value=ok(ADMIN))
    await channel.send_test(sample_message())
    assert send.call_count == 1


@respx.mock
async def test_the_token_never_leaks_from_exceptions_logs_or_redaction(caplog):
    token = random_token()
    key = token.split(":")[1]
    caplog.set_level(logging.DEBUG)
    respx.post(f"{API_BASE}/bot{token}/getMe").mock(side_effect=httpx.ConnectError(f"boom {API_BASE}/bot{token}/getMe"))
    respx.post(f"{API_BASE}/bot{token}/sendMessage").mock(
        return_value=err(400, f"Bad Request: echo bot{token} {token}")
    )
    errors: list[str] = []
    with pytest.raises(ChannelConfigError) as exc:
        await validate(token)
    errors.append(str(exc.value))
    assert exc.value.__cause__ is None and exc.value.__suppress_context__
    with pytest.raises(DeliveryError) as exc2:
        await call_api(token, "sendMessage", {"chat_id": CHAT, "text": "x"})
    errors += [str(exc2.value), repr(exc2.value), sanitize_error(exc2.value)]
    logging.getLogger("httpx").info("HTTP Request: %s %s", "POST", f"{API_BASE}/bot{token}/getMe")
    logging.getLogger("httpx").info(f"HTTP Request: POST {API_BASE}/bot{token}/getMe")
    errors += [r.getMessage() for r in caplog.records]
    errors.append(redact_url(f"{API_BASE}/bot{token}/sendMessage?x=1"))
    for text in errors:
        assert token not in text and key not in text, text
    assert redact_url(f"{API_BASE}/bot{token}/sendMessage") == f"{API_BASE}/bot***/sendMessage"
    assert redact_url("https://user:pw@example.com/a?b=c") == "https://example.com/a"
