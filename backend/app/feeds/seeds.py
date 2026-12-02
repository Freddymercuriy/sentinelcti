"""Feed source catalogue: one row per ``FEED_KEYS`` entry, inserted once and then owned by operators.

The built-in feeds are their own connector (``connector = key``) and belong to ``module = 'intel'``; Module 8
sources are created through the regional registry (``app.regional``), never seeded.

``ON CONFLICT (key) DO NOTHING`` keeps changes made through ``PATCH /feeds/{key}`` across restarts.
Sources whose ``default_confidence`` is not applicable (vulnerability feeds) keep the column default.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

# Stable ids per key so every environment refers to the same source rows.
FEED_SOURCE_NAMESPACE = uuid.UUID("5d1f0c8e-3b0a-4e57-9f43-2a6f1c9e7b10")


@dataclass(frozen=True)
class FeedSeed:
    key: str
    name: str
    reliability: str
    default_confidence: int | None
    interval_seconds: int
    requires_key: bool
    integration_name: str | None
    enabled: bool
    default_tlp: str = "clear"


FEED_SEEDS: tuple[FeedSeed, ...] = (
    FeedSeed("nvd", "NIST NVD (CVE API 2.0)", "A", None, 3600, False, "nvd", True),
    FeedSeed("cisa_kev", "CISA Known Exploited Vulnerabilities", "A", None, 3600, False, None, True),
    FeedSeed("urlhaus", "abuse.ch URLhaus", "B", 80, 900, True, "abusech", True),
    FeedSeed("malwarebazaar", "abuse.ch MalwareBazaar", "B", 75, 900, True, "abusech", True),
    FeedSeed("threatfox", "abuse.ch ThreatFox", "B", 75, 900, True, "abusech", True),
    FeedSeed("otx", "AlienVault OTX", "C", 60, 3600, True, "otx", True),
    # MISP communities usually share under TLP:AMBER; untagged events must not be over-shared.
    FeedSeed("misp", "MISP", "B", 70, 3600, True, "misp", False, default_tlp="amber"),
)


def feed_source_id(key: str) -> uuid.UUID:
    return uuid.uuid5(FEED_SOURCE_NAMESPACE, key)


async def apply(conn: AsyncConnection) -> None:
    for seed in FEED_SEEDS:
        values = {
            "id": feed_source_id(seed.key),
            "key": seed.key,
            "name": seed.name,
            "connector": seed.key,
            "enabled": seed.enabled,
            "reliability": seed.reliability,
            "interval_seconds": seed.interval_seconds,
            "requires_key": seed.requires_key,
            "integration_name": seed.integration_name,
            "default_tlp": seed.default_tlp,
        }
        if seed.default_confidence is not None:
            values["default_confidence"] = seed.default_confidence
        columns = ", ".join(values)
        params = ", ".join(f":{name}" for name in values)
        await conn.execute(
            text(f"INSERT INTO feed_sources ({columns}) VALUES ({params}) ON CONFLICT (key) DO NOTHING"),  # noqa: S608 - fixed column names
            values,
        )
