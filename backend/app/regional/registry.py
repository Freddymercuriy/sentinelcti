"""Source registry: admin-approved regional sources (``feed_sources`` with ``module='regional'`` + a profile).

Every regional source is created disabled, carries a legal reference and its approver, and runs under the
``regional_watch`` lawful basis (legitimate interests, the platform LIA unless another is given). Enabling needs a
registered connector (none ship in stage 1, so enabling answers 409 ``connector_unavailable``). All state changes are
audited by the API in the same transaction.
"""

from __future__ import annotations

import uuid
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.config import get_settings
from app.core.privacy import SYSTEM_PURPOSES
from app.models import FeedSource, RegionalSettings, RegionalSourceCandidate, RegionalSourceProfile, utcnow
from app.models.regional import COUNTRIES, DEFAULT_PUBLICATION_POLICY_BY_RELIABILITY
from app.regional.connector_configs import GDELT_FIPS, ConfigError, validate_source_config

# A broad default for GDELT candidates; admins narrow it on approval (``config``) or later (PATCH).
DEFAULT_GDELT_QUERY = '(cyberattack OR ransomware OR hackers OR "data breach" OR phishing OR DDoS)'
PROFILE_FIELDS = (
    "source_type",
    "country_focus",
    "language",
    "publication_policy",
    "legal_ref",
    "source_family",
    "attribution",
    "notes",
)
SOURCE_FIELDS = ("name", "reliability", "interval_seconds", "lia_ref")


async def get_settings_row(session: AsyncSession) -> RegionalSettings:
    row = await session.get(RegionalSettings, 1)
    if row is None:  # seeded; recreated defensively (e.g. after a manual delete)
        row = RegionalSettings(id=1)
        session.add(row)
        await session.flush()
    return row


async def default_policy(session: AsyncSession, reliability: str) -> str:
    policies = (await get_settings_row(session)).publication_policy_by_reliability or {}
    return str(policies.get(reliability) or DEFAULT_PUBLICATION_POLICY_BY_RELIABILITY[reliability])


def default_family(key: str, connector: str, config: dict[str, Any]) -> str:
    """Groups sources of one publisher (used for corroboration later): the web host, the channel, else the key."""
    if connector in ("rss", "html") and config.get("url"):
        host = (urlsplit(str(config["url"])).hostname or "").removeprefix("www.")
        if host:
            return host[:64]
    if connector.startswith("telegram") and config.get("channel"):
        return f"telegram:{config['channel']}".lower()[:64]
    return key


async def checked_config(connector: str, config: dict[str, Any]) -> dict[str, Any]:
    try:
        return await validate_source_config(connector, config)
    except ConfigError as exc:
        raise ApiError(422, "invalid_config", str(exc)) from None


async def get_regional_source(session: AsyncSession, key: str) -> tuple[FeedSource, RegionalSourceProfile | None]:
    source = await session.scalar(select(FeedSource).where(FeedSource.key == key, FeedSource.module == "regional"))
    if source is None:
        raise ApiError(404, "not_found", "Regional source not found")
    return source, await session.get(RegionalSourceProfile, source.id)


async def create_source(
    session: AsyncSession,
    *,
    approved_by: uuid.UUID,
    key: str,
    name: str,
    connector: str,
    config: dict[str, Any],
    reliability: str,
    source_type: str,
    legal_ref: str,
    country_focus: list[str],
    language: str | None = None,
    publication_policy: str | None = None,
    interval_seconds: int = 3600,
    lia_ref: str | None = None,
    source_family: str | None = None,
    attribution: str | None = None,
    notes: str | None = None,
) -> tuple[FeedSource, RegionalSourceProfile]:
    if await session.scalar(select(FeedSource.id).where(FeedSource.key == key)) is not None:
        raise ApiError(409, "conflict", "A feed source with this key already exists")
    cleaned = await checked_config(connector, config)
    source = FeedSource(
        id=uuid.uuid4(),
        key=key,
        name=name,
        connector=connector,
        module="regional",
        config=cleaned,
        enabled=False,
        reliability=reliability,
        interval_seconds=interval_seconds,
        lawful_basis="legitimate_interests",
        purpose=SYSTEM_PURPOSES["regional_watch"],
        lia_ref=lia_ref or get_settings().default_lia_ref,
    )
    session.add(source)
    await session.flush()
    profile = RegionalSourceProfile(
        source_id=source.id,
        source_type=source_type,
        country_focus=list(country_focus),
        language=language,
        publication_policy=publication_policy or await default_policy(session, reliability),
        legal_ref=legal_ref,
        approved_by=approved_by,
        approved_at=utcnow(),
        source_family=source_family or default_family(key, connector, cleaned),
        attribution=attribution,
        notes=notes,
    )
    session.add(profile)
    await session.flush()
    return source, profile


async def update_source(
    session: AsyncSession, source: FeedSource, profile: RegionalSourceProfile | None, changes: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    """Apply a partial update; returns ``{field: {"from": old, "to": new}}`` for the fields that changed."""
    if profile is None:
        raise ApiError(409, "conflict", "This source has no registry profile")
    if "config" in changes:
        changes["config"] = await checked_config(source.connector, changes["config"])
    diff: dict[str, dict[str, Any]] = {}
    for field, value in changes.items():
        target: Any = profile if field in PROFILE_FIELDS else source
        old = getattr(target, field)
        if old != value:
            diff[field] = {"from": old, "to": value}
            setattr(target, field, value)
    if "config" in diff:
        source.cursor = {}  # the cursor belongs to the old URL/query
    await session.flush()
    return diff


def candidate_config(candidate: RegionalSourceCandidate) -> dict[str, Any]:
    if candidate.connector in ("rss", "html"):
        return {"url": candidate.url}
    if candidate.connector == "gdelt":
        return {"query": DEFAULT_GDELT_QUERY, "countries": list(GDELT_FIPS)}
    if candidate.connector == "ransomwarelive":
        return {"countries": list(candidate.country_focus or COUNTRIES)}
    return {}


async def get_candidate(session: AsyncSession, candidate_id: uuid.UUID) -> RegionalSourceCandidate:
    candidate = await session.get(RegionalSourceCandidate, candidate_id)
    if candidate is None:
        raise ApiError(404, "not_found", "Candidate not found")
    return candidate


def ensure_proposed(candidate: RegionalSourceCandidate) -> None:
    if candidate.status != "proposed":
        raise ApiError(409, "conflict", f"This candidate was already {candidate.status}")
