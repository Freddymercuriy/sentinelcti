"""Matching published reports against the organization's own **verified** assets.

Assets: ``domain`` and ``hostname`` assets with ``verified_at`` set, and ``brand`` assets that are verified and
have ``monitor_brand`` on. Matching is case-insensitive on word boundaries in the stored masked title, snippet and
claimed victim; a domain asset also matches a mention or IOC host that equals it or is one of its subdomains. A hit
emits ``regional.asset_match`` (``{incident_id, item_id, asset_id, matched, ...}``); ``matched`` is the asset value,
never item text.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Asset

NETWORK_TYPES = ("domain", "hostname")


@dataclass(frozen=True)
class AssetTerm:
    id: uuid.UUID
    type: str
    value: str
    pattern: re.Pattern[str]


def _pattern(asset_type: str, value: str) -> re.Pattern[str]:
    escaped = re.escape(value.lower())
    if asset_type in NETWORK_TYPES:
        return re.compile(rf"(?<![\w.-]){escaped}(?![\w-]|\.[\w-])")
    return re.compile(rf"(?<!\w){escaped}(?!\w)")


async def load_asset_terms(session: AsyncSession) -> list[AssetTerm]:
    rows = await session.execute(
        select(Asset.id, Asset.type, Asset.value).where(
            Asset.verified_at.is_not(None),
            or_(Asset.type.in_(NETWORK_TYPES), and_(Asset.type == "brand", Asset.monitor_brand.is_(True))),
        )
    )
    terms = []
    for asset_id, asset_type, value in rows:
        cleaned = " ".join(str(value).split()).lower().rstrip(".")
        if len(cleaned) >= 3:
            terms.append(AssetTerm(asset_id, asset_type, cleaned, _pattern(asset_type, cleaned)))
    return terms


def _host_of(value: str) -> str:
    host = value.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    return host.lower().rstrip(".")


def match_assets(
    terms: Sequence[AssetTerm], *, texts: Sequence[str], hosts: Sequence[str]
) -> list[tuple[AssetTerm, str]]:
    haystack = "\n".join(t for t in texts if t).lower()
    host_set = {_host_of(h) for h in hosts if h}
    hits: list[tuple[AssetTerm, str]] = []
    for term in terms:
        found = bool(term.pattern.search(haystack))
        if not found and term.type in NETWORK_TYPES:
            found = any(h == term.value or h.endswith("." + term.value) for h in host_set)
        if found:
            hits.append((term, term.value))
    return hits
