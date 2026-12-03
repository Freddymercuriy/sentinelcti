"""``load-secrets`` creates the disabled regional feed channel from TELEGRAM_BOT_TOKEN / TELEGRAM_CHANNEL_ID without
contacting Telegram; ``regional-smoke`` refuses without ``--confirm yes`` (the real command is never run here: the
Bot API is mocked with respx)."""

from __future__ import annotations

import json

import httpx
import respx
from sqlalchemy import select

from app import cli
from app.core import crypto
from app.models import AuditLog, NotificationChannel
from app.outputs.channels.telegram import API_BASE
from app.outputs.delivery import channel_secret
from tests.helpers.regional_publish_factories import CHAT, random_token


async def feed_channel(session) -> NotificationChannel | None:
    stmt = select(NotificationChannel).where(NotificationChannel.name == cli.FEED_CHANNEL_NAME)
    return await session.scalar(stmt.execution_options(populate_existing=True))


@respx.mock
async def test_load_secrets_creates_a_disabled_feed_channel_and_never_calls_telegram(session):
    token = random_token()
    env = {"TELEGRAM_BOT_TOKEN": token, "TELEGRAM_CHANNEL_ID": CHAT}
    assert (await cli.load_secrets(env))["telegram_channel"] == "set"
    channel = await feed_channel(session)
    assert channel.type == "telegram" and channel.enabled is False
    assert channel.config == {"chat_id": CHAT, "regional_feed": True}
    assert token not in channel.secret_ciphertext and await channel_secret(channel) == token
    assert (await cli.load_secrets(env))["telegram_channel"] == "unchanged"

    channel.enabled = True
    await session.commit()
    rotated = random_token()
    assert (await cli.load_secrets({**env, "TELEGRAM_BOT_TOKEN": rotated}))["telegram_channel"] == "set"
    channel = await feed_channel(session)
    assert channel.enabled is False and await channel_secret(channel) == rotated  # re-enable through the UI checks

    audit = (
        (await session.execute(select(AuditLog).where(AuditLog.target_type == "channel").order_by(AuditLog.id)))
        .scalars()
        .all()
    )
    assert [a.action for a in audit] == ["channel.create", "channel.update"]
    for entry in audit:
        text = json.dumps(entry.details)
        assert token.split(":")[1] not in text and rotated.split(":")[1] not in text
    assert not respx.calls  # no request to the Bot API


@respx.mock
async def test_load_secrets_replaces_an_unreadable_bot_token_and_disables_the_channel(session):
    """After the dev Vault restarts the stored token is unreadable: load-secrets stores the .env token again and
    disables the channel, as for a changed token, so an admin re-enables it through the UI's Bot API checks."""
    token = random_token()
    env = {"TELEGRAM_BOT_TOKEN": token, "TELEGRAM_CHANNEL_ID": CHAT}
    assert (await cli.load_secrets(env))["telegram_channel"] == "set"
    channel = await feed_channel(session)
    channel.enabled = True
    channel.secret_ciphertext = await crypto.encrypt_secret(token, context="another-key")
    await session.commit()

    assert (await cli.load_secrets(env))["telegram_channel"] == "replaced"
    channel = await feed_channel(session)
    assert channel.enabled is False and await channel_secret(channel) == token
    assert (await cli.load_secrets(env))["telegram_channel"] == "unchanged"
    audit = (
        (await session.execute(select(AuditLog).where(AuditLog.target_type == "channel").order_by(AuditLog.id)))
        .scalars()
        .all()
    )
    assert [a.details["previous_secret_unreadable"] for a in audit] == [False, True]
    assert token.split(":")[1] not in json.dumps([a.details for a in audit])
    assert not respx.calls  # no request to the Bot API


async def test_load_secrets_feed_channel_validation(session):
    assert (await cli.load_secrets({}))["telegram_channel"] == "skipped"
    assert (await cli.load_secrets({"TELEGRAM_CHANNEL_ID": CHAT}))["telegram_channel"] == "error:incomplete"
    bad = {"TELEGRAM_BOT_TOKEN": "not-a-token", "TELEGRAM_CHANNEL_ID": CHAT}
    assert (await cli.load_secrets(bad))["telegram_channel"] == "error:invalid_value"
    bad = {"TELEGRAM_BOT_TOKEN": random_token(), "TELEGRAM_CHANNEL_ID": "channel"}
    assert (await cli.load_secrets(bad))["telegram_channel"] == "error:invalid_value"
    assert await feed_channel(session) is None


async def test_regional_smoke_needs_explicit_consent(session):
    code, message = await cli.regional_smoke(None)
    assert code == 2 and "--confirm yes" in message
    code, message = await cli.regional_smoke("yes")
    assert code == 1 and "load-secrets" in message


@respx.mock
async def test_regional_smoke_checks_the_bot_then_sends_one_post(session):
    token = random_token()
    await cli.load_secrets({"TELEGRAM_BOT_TOKEN": token, "TELEGRAM_CHANNEL_ID": CHAT})
    base = f"{API_BASE}/bot{token}"
    me = {"id": 42, "is_bot": True, "first_name": "Feed"}
    respx.post(f"{base}/getMe").mock(return_value=httpx.Response(200, json={"ok": True, "result": me}))
    respx.post(f"{base}/getChat").mock(
        return_value=httpx.Response(200, json={"ok": True, "result": {"id": -100, "type": "channel", "title": "Feed"}})
    )
    respx.post(f"{base}/getChatMember").mock(
        return_value=httpx.Response(200, json={"ok": True, "result": {"status": "member", "user": me}})
    )
    send = respx.post(f"{base}/sendMessage").mock(
        return_value=httpx.Response(200, json={"ok": True, "result": {"message_id": 9}})
    )
    code, message = await cli.regional_smoke("yes")
    assert code == 1 and "not an administrator" in message and send.call_count == 0
    respx.post(f"{base}/getChatMember").mock(
        return_value=httpx.Response(
            200, json={"ok": True, "result": {"status": "administrator", "user": me, "can_post_messages": True}}
        )
    )
    code, message = await cli.regional_smoke("yes")
    assert code == 0 and "sent test post 9" in message and send.call_count == 1
    assert token not in message
