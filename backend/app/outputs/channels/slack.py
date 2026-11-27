"""Slack incoming webhook: Block Kit message with a plain-text fallback. The secret is the webhook URL."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.outputs.channels.base import Channel, ChannelConfigError, check_url, http_failure, post
from app.outputs.channels.text import facts
from app.outputs.messages import Message

HOOK_RE = re.compile(r"^https://hooks\.slack\.com/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$")
SEVERITY_EMOJI = {
    "critical": ":red_circle:",
    "high": ":large_orange_circle:",
    "medium": ":large_yellow_circle:",
    "low": ":large_blue_circle:",
    "info": ":white_circle:",
}
HEADER_LIMIT = 150  # Block Kit plain_text header
SECTION_LIMIT = 3000
FIELD_LIMIT = 2000


def escape(text: str) -> str:
    """Slack mrkdwn control characters (&, <, >); stops ``<!channel>`` pings and spoofed links."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def slack_payload(message: Message) -> dict[str, Any]:
    severity = message.severity.upper()
    fallback = f"[{severity}] {escape(message.title)}"
    if message.risk_score is not None:
        fallback += f" (risk {message.risk_score})"
    fallback += f" {message.link}"
    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": _clip(f"{severity}: {message.title}", HEADER_LIMIT), "emoji": True},
        },
        {
            "type": "section",
            "fields": [
                {
                    "type": "mrkdwn",
                    "text": _clip(
                        f"*{escape(label)}*\n"
                        + (f"{SEVERITY_EMOJI.get(message.severity, '')} " if label == "Severity" else "")
                        + escape(value),
                        FIELD_LIMIT,
                    ),
                }
                for label, value in facts(message)[:10]
            ],
        },
    ]
    if message.summary:
        blocks.append(
            {"type": "section", "text": {"type": "mrkdwn", "text": _clip(escape(message.summary), SECTION_LIMIT)}}
        )
    button = "Open report" if message.kind == "report" else "Open in SentinelCTI"
    blocks.append(
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": button},
                    "url": message.link,
                    "action_id": f"sentinel_open_{message.kind}",
                }
            ],
        }
    )
    blocks.append(
        {"type": "context", "elements": [{"type": "mrkdwn", "text": escape(f"{message.event_type} · id {message.id}")}]}
    )
    return {"text": _clip(fallback, SECTION_LIMIT), "blocks": blocks, "unfurl_links": False, "unfurl_media": False}


class SlackConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SlackChannel(Channel):
    type = "slack"
    config_model = SlackConfig
    secret_required = True

    @classmethod
    async def check_destination(cls, config: Any, secret: str | None) -> None:
        if not secret or not HOOK_RE.match(secret):
            raise ChannelConfigError(
                "the secret must be a Slack incoming webhook URL (https://hooks.slack.com/services/...)"
            )
        await check_url(secret)

    async def send(self, message: Message) -> None:
        if not self.secret:
            raise ChannelConfigError("slack channel has no webhook URL")
        result = await post(self.secret, json_body=slack_payload(message))
        if not result.ok:
            raise http_failure("Slack", result, result.text.strip()[:200])
