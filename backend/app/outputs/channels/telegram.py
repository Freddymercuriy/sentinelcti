"""Telegram channel: posts through the Telegram Bot API (``sendMessage``, HTML parse mode).

* Config: ``chat_id``, a public channel ``@username`` or a ``-100...`` channel id, and ``regional_feed`` (the channel
  receives the Module 8 publications; default false, so an alert-only channel never gets them).
* Secret: the bot token (``<bot id>:<key>``), stored like every channel secret (Vault Transit, ``channel:{id}``).
* Save time (``validate_config``): ``getMe`` (token valid, bot id), ``getChat`` (exists and is a channel),
  ``getChatMember(bot)`` (administrator with ``can_post_messages``). Errors are precise and safe: token rejected,
  chat not found, not a channel, not an administrator, cannot post.
* ``send(message)``: an alert, report notice or test message rendered as HTML (alerting path).
* ``send_text(html, reply_to=...)``: used by the regional publisher; returns the Telegram ``message_id``.

The bot token travels in the URL path (``/bot<token>/<method>``). It never leaves this module in clear text:
every failure is re-raised as ``DeliveryError``/``TelegramApiError`` with the token scrubbed
(``sanitize_error(secrets=[token])``) and without the original exception chained; the httpx client has no event
hooks, and a logging filter masks ``/bot<token>`` in ``httpx``/``httpcore`` records even at DEBUG.
The API host is a constant (not user input), so there is no SSRF destination to validate.

Bot API facts (core.telegram.org/bots/api, Bot API 10.5, 2026-11-22): ``text`` is "1-4096 characters after entities
parsing"; HTML tags b, i, u, s, a, code, pre, blockquote, tg-spoiler, tg-emoji, tg-time; only ``&lt; &gt; &amp;
&quot;`` are supported named entities; ``link_preview_options.is_disabled``; ``reply_parameters.message_id`` and
``allow_sending_without_reply``; ``getChatMember`` -> ``ChatMemberAdministrator.can_post_messages`` (channels only);
error responses carry ``ok=false``, ``description``, ``error_code`` and optional ``parameters.retry_after``.
"""

from __future__ import annotations

import html
import logging
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.core.http import fetch, outbound_client
from app.outputs.channels.base import Channel, ChannelConfigError, DeliveryError
from app.outputs.channels.text import facts
from app.outputs.messages import Message
from app.outputs.sanitize import sanitize_error

API_BASE = "https://api.telegram.org"
TIMEOUT_SECONDS = 15.0
MAX_RESPONSE_BYTES = 64 * 1024
MAX_TEXT = 4096  # "1-4096 characters after entities parsing"
TOKEN_RE = re.compile(r"^\d{3,20}:[A-Za-z0-9_-]{20,100}$")
CHAT_ID_PATTERN = r"^(@[A-Za-z][A-Za-z0-9_]{3,30}[A-Za-z0-9]|-100\d{5,16})$"
_BOT_PATH = re.compile(r"/bot\d+:[^/?#\s'\"]*")
SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


# --------------------------------------------------------------------------- HTML helpers (Bot API HTML mode)


def escape_html(text: str) -> str:
    """Escape ``&``, ``<``, ``>`` (and ``"`` for attribute values) with the named entities Telegram accepts."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


_TAG = re.compile(r"<[^>]*>")


def visible_text(markup: str) -> str:
    """The text Telegram shows for ``markup`` built by this module: tags removed, entities decoded."""
    return html.unescape(_TAG.sub("", markup))


def text_length(text: str) -> int:
    """Length in UTF-16 code units (Telegram measures entity offsets this way; >= the code-point count)."""
    return len(text.encode("utf-16-le")) // 2


def visible_length(markup: str) -> int:
    return text_length(visible_text(markup))


def clip(text: str, limit: int) -> str:
    """Cut plain ``text`` to at most ``limit`` UTF-16 units (``…`` included) without splitting a character."""
    if text_length(text) <= limit:
        return text
    if limit <= 0:
        return ""
    out: list[str] = []
    used = 0
    for ch in text:
        size = text_length(ch)
        if used + size > limit - 1:
            break
        out.append(ch)
        used += size
    return "".join(out).rstrip() + "…"


# --------------------------------------------------------------------------- token hygiene


def mask_bot_path(text: str) -> str:
    return _BOT_PATH.sub("/bot***", text)


class _BotTokenLogFilter(logging.Filter):
    """Masks ``/bot<token>`` in httpx/httpcore records (they log request URLs) whatever the log level."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str) and "/bot" in record.msg:
            record.msg = mask_bot_path(record.msg)
        if record.args:
            args = record.args if isinstance(record.args, tuple) else (record.args,)
            if any("/bot" in str(a) for a in args):
                record.args = tuple(mask_bot_path(str(a)) if "/bot" in str(a) else a for a in args)
        return True


_LOG_FILTER = _BotTokenLogFilter()
for _name in ("httpx", "httpcore"):
    _logger = logging.getLogger(_name)
    if _LOG_FILTER not in _logger.filters:
        _logger.addFilter(_LOG_FILTER)


# --------------------------------------------------------------------------- Bot API client


class TelegramApiError(DeliveryError):
    """``ok=false`` from the Bot API. ``retry_after`` is set on HTTP 429 (seconds to wait)."""

    def __init__(self, method: str, error_code: int, description: str, retry_after: int | None = None) -> None:
        self.method = method
        self.error_code = error_code
        self.description = description
        self.retry_after = retry_after
        super().__init__(f"Telegram {method} failed ({error_code}): {description}")


async def call_api(token: str, method: str, payload: dict[str, Any] | None = None) -> Any:
    """POST ``payload`` to ``method``; returns ``result``. Raises ``DeliveryError``/``TelegramApiError`` with the
    token scrubbed and no chained exception (tracebacks would otherwise carry the URL)."""
    url = f"{API_BASE}/bot{token}/{method}"
    error: str | None = None
    try:
        async with outbound_client(timeout=TIMEOUT_SECONDS) as client:
            result = await fetch(client, "POST", url, json=payload or {}, max_bytes=MAX_RESPONSE_BYTES)
    except Exception as exc:
        error = mask_bot_path(sanitize_error(exc, secrets=[token]))
    if error is not None:
        raise DeliveryError(f"could not reach the Telegram Bot API ({method}): {error}")
    try:
        body = result.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        raise DeliveryError(f"Telegram {method} returned HTTP {result.status_code} without a JSON body")
    if body.get("ok") is True:
        return body.get("result")
    raw_params = body.get("parameters")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
    retry_after = params.get("retry_after")
    code = body.get("error_code")
    description = mask_bot_path(sanitize_error(str(body.get("description") or "no description"), secrets=[token]))
    raise TelegramApiError(
        method,
        int(code) if isinstance(code, int) else result.status_code,
        description[:200],
        int(retry_after) if isinstance(retry_after, int) and retry_after >= 0 else None,
    )


def _friendly(exc: TelegramApiError) -> str:
    desc = exc.description.lower()
    if exc.error_code == 401:
        return "Telegram rejected the bot token (401 Unauthorized)"
    if "chat not found" in desc:
        return "chat not found: check chat_id and add the bot to the channel as an administrator"
    if exc.error_code == 403:
        return "the bot is not a member of this chat: add it to the channel as an administrator"
    if exc.error_code == 429:
        return f"Telegram rate limit, retry after {exc.retry_after or '?'} s"
    return f"Telegram {exc.method} failed ({exc.error_code}): {exc.description}"


async def check_bot_can_post(token: str, chat_id: str) -> dict[str, Any]:
    """``getMe`` + ``getChat`` + ``getChatMember(bot)``; returns ``{bot_username, chat_title, chat_type}``."""
    try:
        me = await call_api(token, "getMe")
        bot_id = me.get("id") if isinstance(me, dict) else None
        if not isinstance(bot_id, int):
            raise ChannelConfigError("Telegram getMe did not return the bot id")
        chat = await call_api(token, "getChat", {"chat_id": chat_id})
        chat_type = chat.get("type") if isinstance(chat, dict) else None
        if chat_type != "channel":
            raise ChannelConfigError(f"chat_id must be a Telegram channel (this chat is a {chat_type or 'unknown'})")
        member = await call_api(token, "getChatMember", {"chat_id": chat_id, "user_id": bot_id})
    except TelegramApiError as exc:
        raise ChannelConfigError(_friendly(exc)) from None
    except DeliveryError as exc:
        raise ChannelConfigError(str(exc)) from None
    status = member.get("status") if isinstance(member, dict) else None
    if status not in ("administrator", "creator"):
        raise ChannelConfigError(
            "the bot is not an administrator of the channel: add it with the 'Post messages' right"
        )
    if status == "administrator" and member.get("can_post_messages") is not True:
        raise ChannelConfigError("the bot is an administrator but cannot post: enable its 'Post messages' right")
    return {
        "bot_username": me.get("username"),
        "chat_title": chat.get("title"),
        "chat_type": chat_type,
    }


# --------------------------------------------------------------------------- channel


class TelegramConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chat_id: str = Field(pattern=CHAT_ID_PATTERN, description="@channelusername or -100... channel id")
    regional_feed: bool = Field(default=False, description="Receives the Module 8 regional publications")


def alert_html(message: Message) -> str:
    """Alert / report / test notice in Bot API HTML (everything escaped, within the 4096 limit)."""
    emoji = SEVERITY_EMOJI.get(message.severity, "")
    head = f"{emoji} <b>{escape_html(clip(f'{message.severity.upper()}: {message.title}', 300))}</b>"
    lines = [head, ""]
    lines += [f"<b>{escape_html(label)}:</b> {escape_html(clip(value, 300))}" for label, value in facts(message)]
    button = "Open report" if message.kind == "report" else "Open in SentinelCTI"
    tail = f'<a href="{escape_html(message.link)}">{escape_html(button)}</a>'
    used = visible_length("\n".join([*lines, "", tail]))
    if message.summary:
        room = MAX_TEXT - used - 4
        if room > 20:
            lines += ["", escape_html(clip(message.summary, room))]
    return "\n".join([*lines, "", tail])


class TelegramChannel(Channel):
    type = "telegram"
    config_model = TelegramConfig
    secret_required = True

    @classmethod
    def check_secret(cls, secret: str | None) -> None:
        super().check_secret(secret)
        if secret is not None and not TOKEN_RE.match(secret):
            raise ChannelConfigError("the secret must be a Telegram bot token (<bot id>:<key> from @BotFather)")

    @classmethod
    async def check_destination(cls, config: Any, secret: str | None) -> None:
        if secret is None:  # pragma: no cover - secret_required
            raise ChannelConfigError("telegram channels require a bot token")
        await check_bot_can_post(secret, config.chat_id)

    async def send_test(self, message: Message) -> None:
        """The channel test repeats the save-time checks first, so it reports "not an administrator" or "cannot
        post" precisely instead of a bare 403 from sendMessage."""
        if not self.secret:
            raise ChannelConfigError("telegram channel has no bot token")
        await check_bot_can_post(self.secret, str(self.config.get("chat_id") or ""))
        await self.send(message)

    async def send_text(self, text: str, *, reply_to: int | None = None) -> int:
        """Send ``text`` (Bot API HTML) to the configured chat; returns the new ``message_id``."""
        if not self.secret:
            raise ChannelConfigError("telegram channel has no bot token")
        payload: dict[str, Any] = {
            "chat_id": self.config["chat_id"],
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
        }
        if reply_to is not None:
            payload["reply_parameters"] = {"message_id": reply_to, "allow_sending_without_reply": True}
        result = await call_api(self.secret, "sendMessage", payload)
        message_id = result.get("message_id") if isinstance(result, dict) else None
        if not isinstance(message_id, int):
            raise DeliveryError("Telegram sendMessage returned no message_id")
        return message_id

    async def send(self, message: Message) -> None:
        await self.send_text(alert_html(message))
