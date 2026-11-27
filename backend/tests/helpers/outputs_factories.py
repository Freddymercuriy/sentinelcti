"""Outputs test helpers: fake DNS for the SSRF guard, sample messages, channel rows with encrypted secrets."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core import crypto, ssrf
from app.models import Alert, NotificationChannel
from app.outputs import messages

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "outputs"
SLACK_HOOK = "https://hooks.slack.com/services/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"
HEC_TOKEN = "e6c5b2e4-7d0a-4c1f-9a43-2f6a1b8d9c10"
HMAC_KEY = "whsec-6f1c0a9e4b7d2c8f3a5e"
PUBLIC_DNS = {
    "hooks.slack.com": ["52.89.214.238"],
    "soar.example.com": ["34.120.44.10"],
    "splunk.example.com": ["34.98.10.20"],
    "siem.example.com": ["34.98.10.21"],
}


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text())


def fake_dns(monkeypatch: Any, mapping: dict[str, list[str]] | None = None) -> dict[str, list[str]]:
    """Replace system DNS used by ``app.core.ssrf``; IP literals resolve to themselves.

    Returns the live mapping: tests mutate it to simulate DNS changes (rebinding) between save and send.
    """
    table = dict(PUBLIC_DNS if mapping is None else mapping)

    async def resolve(host: str) -> list[str]:
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        if host in table:
            return list(table[host])
        raise OSError(f"cannot resolve {host}")

    monkeypatch.setattr(ssrf, "system_resolve", resolve)
    return table


def alert_row(**kw: Any) -> Alert:
    values: dict[str, Any] = {
        "id": uuid.UUID("5f0c6f62-7c1e-4a4e-9f4e-0d6a1f0e2b11"),
        "event_type": "vuln.asset_match",
        "title": "CVE-2024-3400 (CVSS 10.0, CISA KEV) affects vpn.example.com",
        "summary": "PAN-OS GlobalProtect command injection (CVE-2024-3400) matches vpn.example.com.",
        "severity": "critical",
        "risk_score": 100,
        "status": "new",
        "attack_techniques": ["T1190", "T1059"],
        "created_at": dt.datetime(2026, 11, 26, 8, 30, tzinfo=dt.UTC),
        "entity_type": "vulnerability",
        "entity_id": "CVE-2024-3400",
        "fingerprint": "f" * 64,
    }
    values.update(kw)
    return Alert(**values)


def sample_message(**kw: Any) -> messages.Message:
    return messages.alert_message(alert_row(**kw), "vpn.example.com")


async def make_output_channel(
    session: AsyncSession, *, type: str = "webhook", secret: str | None = None, **kw: Any
) -> NotificationChannel:
    """A channel row as the API stores it: id set first, secret encrypted with ``channel:{id}``."""
    defaults: dict[str, dict[str, Any]] = {
        "slack": {},
        "email": {"recipients": ["soc@example.com"]},
        "webhook": {"url": "https://soar.example.com/hooks/sentinel"},
        "syslog_cef": {"host": "127.0.0.1", "port": 6514, "protocol": "tcp"},
        "splunk_hec": {"url": "https://splunk.example.com:8088", "index": "security"},
    }
    channel_id = kw.pop("id", None) or uuid.uuid4()
    channel = NotificationChannel(
        id=channel_id,
        type=type,
        name=kw.pop("name", f"{type} {uuid.uuid4().hex[:6]}"),
        config=kw.pop("config", defaults[type]),
        min_severity=kw.pop("min_severity", "low"),
        **kw,
    )
    if secret is not None:
        channel.secret_ciphertext = await crypto.encrypt_secret(secret, context=f"channel:{channel_id}")
        channel.secret_fingerprint = crypto.secret_fingerprint(secret)
    session.add(channel)
    await session.flush()
    return channel
