"""E-mail channel: plain text + escaped HTML through ``app.core.mailer.send_email`` (global SMTP settings)."""

from __future__ import annotations

import html
from typing import Any

from email_validator import EmailNotValidError, validate_email
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core import mailer
from app.outputs.channels.base import Channel
from app.outputs.channels.text import facts, subject
from app.outputs.messages import Message

MAX_RECIPIENTS = 20


class EmailConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipients: list[str] = Field(min_length=1, max_length=MAX_RECIPIENTS)

    @field_validator("recipients")
    @classmethod
    def _addresses(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for raw in value:
            if len(raw) > 254 or any(ch in raw for ch in "\r\n"):
                raise ValueError("invalid recipient address")
            try:
                address = validate_email(raw.strip(), check_deliverability=False).normalized
            except EmailNotValidError:
                raise ValueError("invalid recipient address") from None
            if address.lower() not in seen:
                seen.add(address.lower())
                out.append(address)
        return out


def render_text(message: Message) -> str:
    lines = [message.title, ""]
    lines += [f"{label}: {value}" for label, value in facts(message)]
    if message.summary:
        lines += ["", message.summary]
    lines += ["", f"Open in SentinelCTI (sign-in required): {message.link}", "", "-- SentinelCTI"]
    return "\n".join(lines)


def render_html(message: Message) -> str:
    e = html.escape
    rows = "".join(
        f'<tr><th align="left" style="padding:4px 12px 4px 0">{e(label)}</th><td>{e(value)}</td></tr>'
        for label, value in facts(message)
    )
    summary = f"<p>{e(message.summary)}</p>" if message.summary else ""
    return (
        '<!doctype html><html><body style="font-family:Arial,Helvetica,sans-serif;color:#1f2933">'
        f'<h2 style="margin:0 0 12px">{e(message.title)}</h2>'
        f'<table cellspacing="0" cellpadding="0">{rows}</table>{summary}'
        f'<p><a href="{e(message.link, quote=True)}">Open in SentinelCTI</a> (sign-in required)</p>'
        '<p style="color:#7b8794;font-size:12px">SentinelCTI notification</p></body></html>'
    )


class EmailChannel(Channel):
    type = "email"
    config_model = EmailConfig
    accepts_secret = False

    async def send(self, message: Message) -> None:
        recipients: list[Any] = list(self.config.get("recipients") or [])
        await mailer.send_email(
            recipients,
            subject(message),
            render_text(message),
            html=render_html(message),
            attachments=message.attachments,
        )
