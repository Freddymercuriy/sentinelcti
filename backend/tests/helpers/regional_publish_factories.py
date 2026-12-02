"""Factories for Module 8 publishing (stage 3): Telegram feed channels, publishable incidents, the publishing switch."""

from __future__ import annotations

import datetime as dt
import secrets
import uuid
from decimal import Decimal

from app.core import crypto
from app.models import NotificationChannel, RegionalIncident, RegionalSettings
from tests.helpers.regional_factories import make_item, make_profile, make_regional_source

NOW = dt.datetime(2026, 12, 6, 6, 30, tzinfo=dt.UTC)  # 11:30 in Tashkent (UTC+5)
CHAT = "@example_channel"


def random_token() -> str:
    return f"{secrets.randbelow(10**9) + 10**9}:{secrets.token_urlsafe(30)[:35]}"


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
