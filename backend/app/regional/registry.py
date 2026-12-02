"""Source registry: admin-approved regional sources (``feed_sources`` with ``module='regional'`` + a profile).

Every regional source is created disabled, carries a legal reference and its approver, and runs under the
``regional_watch`` lawful basis (legitimate interests, the platform LIA unless another is given). Enabling needs a
registered connector (409 ``connector_unavailable`` otherwise) and a complete config (an html source needs its
selector profile; 409 ``config_incomplete``). All state changes are audited by the API in the same transaction.

Telegram sources (``telegram_web``, ``telegram_mtproto``) use source type ``telegram_channel`` and default to the
``review`` publication policy. An MTProto source can be enabled only once the API credentials and the session are
stored (409 ``telegram_not_logged_in``); its ``invite_approval_ref`` (an owner approval for a private invite link) can
only be set through these ``regional:configure`` routes and is audited with the config.

Locked publication policy: sources whose connector is listed in ``LOCKED_POLICY_CONNECTORS`` (``ransomwarelive``
until the legal review of the provider's terms is done; ``onion`` always) run under ``never``: their items are
internal corroboration only. Any other policy answers 409 ``publication_policy_locked``. Keyed connectors get
``requires_key`` and their integration name (the key itself lives in ``integrations``, Vault-encrypted, set through
``PUT /integrations``).

Onion sources (stage 6): created only here (``regional:configure``, with a ``legal_ref``) from an address the owner
entered; never seeded as candidates. Source type ``onion_site``, publication ``never``, lawful-basis purpose and
processing-record type ``darkweb_watch``, default family ``leaksite:<group>``. Enabling one is a soft check against
ransomware.live: ``onion_overlap_warnings`` warns (and the API audits the warning) when an enabled ransomwarelive
source already reports the same group, because a site the aggregator covers should not also be read over Tor.
"""

from __future__ import annotations

import uuid
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.config import get_settings
from app.core.privacy import SYSTEM_PURPOSES
from app.feeds.status import configured_integrations
from app.models import (
    FeedSource,
    RegionalItem,
    RegionalSettings,
    RegionalSourceCandidate,
    RegionalSourceProfile,
    utcnow,
)
from app.models.regional import COUNTRIES, DEFAULT_PUBLICATION_POLICY_BY_RELIABILITY
from app.regional.connector_configs import GDELT_FIPS, ConfigError, check_enable, validate_source_config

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
# connector -> why its sources may never be published (409 publication_policy_locked otherwise)
LOCKED_POLICY_REASONS = {
    "ransomwarelive": "until the legal review of the provider's terms is done",
    "onion": "leak-site listings read over Tor are never published",
}
LOCKED_POLICY_CONNECTORS = frozenset(LOCKED_POLICY_REASONS)
LOCKED_POLICY = "never"
ONION_CONNECTORS = frozenset({"onion"})
ONION_SOURCE_TYPE = "onion_site"
KEYED_CONNECTORS = {"ransomwarelive": "ransomwarelive"}  # connector -> integration name
TELEGRAM_CONNECTORS = frozenset({"telegram_web", "telegram_mtproto"})
TELEGRAM_SOURCE_TYPE = "telegram_channel"
TELEGRAM_DEFAULT_POLICY = "review"  # Telegram posts are unverified first-hand claims: an analyst reviews them first
# extra integrations a connector needs before it can be enabled (409 telegram_not_logged_in otherwise)
LOGIN_INTEGRATIONS = {"telegram_mtproto": ("telegram_mtproto", "telegram_session")}


def check_source_type(connector: str, source_type: str | None) -> None:
    if connector in TELEGRAM_CONNECTORS and source_type is not None and source_type != TELEGRAM_SOURCE_TYPE:
        raise ApiError(422, "validation_error", f"Telegram sources must use source_type '{TELEGRAM_SOURCE_TYPE}'")
    if connector in ONION_CONNECTORS and source_type is not None and source_type != ONION_SOURCE_TYPE:
        raise ApiError(422, "validation_error", f"Onion sources must use source_type '{ONION_SOURCE_TYPE}'")


def locked_policy(connector: str, requested: str | None) -> str | None:
    """The policy a locked connector must use (``None`` when the connector is not locked)."""
    if connector not in LOCKED_POLICY_CONNECTORS:
        return None
    if requested is not None and requested != LOCKED_POLICY:
        raise ApiError(
            409,
            "publication_policy_locked",
            "Sources of this connector are internal corroboration only: publication policy must stay 'never' "
            f"({LOCKED_POLICY_REASONS[connector]})",
        )
    return LOCKED_POLICY


def ensure_runnable(connector: str, config: dict[str, Any]) -> None:
    try:
        check_enable(connector, config)
    except ConfigError as exc:
        raise ApiError(409, "config_incomplete", str(exc)) from None


async def ensure_logged_in(session: AsyncSession, connector: str) -> None:
    """409 ``telegram_not_logged_in`` unless every integration the connector needs holds a secret."""
    needed = LOGIN_INTEGRATIONS.get(connector, ())
    if needed and set(needed) - await configured_integrations(session, needed):
        raise ApiError(
            409,
            "telegram_not_logged_in",
            "Store the Telegram API credentials (make load-secrets) and log in (make telegram-login) first",
        )


async def onion_overlap_warnings(session: AsyncSession, source: FeedSource) -> list[str]:
    """Soft check before an onion source is enabled: does an enabled ransomwarelive source already cover it?

    ransomware.live aggregates leak-site claims, and a site the aggregator covers should not also be read over Tor.
    The group is "covered" when an item of an enabled ransomwarelive source names it as its actor (case-insensitive).
    Without a configured ``group`` the overlap cannot be checked; that is a warning too. Enabling still proceeds.
    """
    if source.connector not in ONION_CONNECTORS:
        return []
    aggregators = list(
        (
            await session.execute(
                select(FeedSource.id, FeedSource.key)
                .where(FeedSource.connector == "ransomwarelive", FeedSource.enabled.is_(True))
                .order_by(FeedSource.key)
            )
        ).all()
    )
    if not aggregators:
        return []
    keys = ", ".join(key for _, key in aggregators)
    group = " ".join(str((source.config or {}).get("group") or "").split())
    if not group:
        return [
            f"An enabled ransomware.live source ({keys}) may already cover this leak site. Set config.group so the "
            "overlap can be checked, and do not read a site over Tor that the aggregator already covers."
        ]
    actors = await session.scalars(
        select(func.unnest(RegionalItem.actors))
        .where(RegionalItem.source_id.in_([source_id for source_id, _ in aggregators]))
        .distinct()
    )
    if group.casefold() in {str(actor).casefold() for actor in actors}:
        return [
            f"The enabled ransomware.live source ({keys}) already reports claims of {group}. Its leak site should "
            "not also be read over Tor: disable this source unless the aggregator misses its listings."
        ]
    return []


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
    if connector in TELEGRAM_CONNECTORS and config.get("username"):
        return f"telegram:{config['username']}".lower()[:64]
    if connector in ONION_CONNECTORS and config.get("group"):
        return f"leaksite:{config['group']}".lower()[:64]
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
    check_source_type(connector, source_type)
    publication_policy = locked_policy(connector, publication_policy) or publication_policy
    if publication_policy is None and connector in TELEGRAM_CONNECTORS:
        publication_policy = TELEGRAM_DEFAULT_POLICY
    integration_name = KEYED_CONNECTORS.get(connector)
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
        purpose=SYSTEM_PURPOSES["darkweb_watch" if connector in ONION_CONNECTORS else "regional_watch"],
        lia_ref=lia_ref or get_settings().default_lia_ref,
        requires_key=integration_name is not None,
        integration_name=integration_name,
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
    if "publication_policy" in changes:
        locked_policy(source.connector, changes["publication_policy"])
    if "source_type" in changes:
        check_source_type(source.connector, changes["source_type"])
    if "config" in changes:
        changes["config"] = await checked_config(source.connector, changes["config"])
        if source.enabled:
            try:
                check_enable(source.connector, changes["config"])
            except ConfigError as exc:
                raise ApiError(422, "invalid_config", str(exc)) from None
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
