"""Default alert rules (Module 7), seeded idempotently by name and without channels.

``ON CONFLICT (name) DO NOTHING``: re-seeding never overwrites an analyst's edits (or re-enables a rule
they disabled). Rule ids are deterministic (uuid5 of the name) so they are stable across environments.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

RULE_NAMESPACE = uuid.UUID("0f1d3b52-7c55-4f0e-9a8e-6c2b9e4d7a10")

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "name": "KEV vulnerability on organization asset",
        "description": "A vulnerability listed in the CISA Known Exploited Vulnerabilities catalog matches an "
        "organization asset. Severity is at least high.",
        "event_type": "vuln.asset_match",
        "conditions": {"field": "cve.kev", "op": "eq", "value": True},
        "severity_floor": "high",
    },
    {
        "name": "Critical CVE on organization asset",
        "description": "A vulnerability with a CVSS base score of 9.0 or more matches an organization asset.",
        "event_type": "vuln.asset_match",
        "conditions": {"field": "cve.cvss", "op": "gte", "value": 9.0},
    },
    {
        "name": "New CISA KEV entry",
        "description": "CISA added a vulnerability to the Known Exploited Vulnerabilities catalog.",
        "event_type": "vuln.kev_added",
        "conditions": {},
    },
    {
        "name": "Threat intelligence hit on organization asset",
        "description": "An indicator with confidence 50 or more matches an organization asset.",
        "event_type": "ioc.asset_match",
        "conditions": {"field": "ioc.confidence", "op": "gte", "value": 50},
    },
    {
        "name": "Credential exposure detected",
        "description": "Credentials of an account on a monitored organization domain appeared in a breach.",
        "event_type": "exposure.detected",
        "conditions": {},
    },
    {
        "name": "Feed failing repeatedly",
        "description": "A threat feed failed three or more times in a row.",
        "event_type": "feed.failed",
        "conditions": {"field": "feed.consecutive_failures", "op": "gte", "value": 3},
        "dedup_window_seconds": 86400,
    },
]

_INSERT = text(
    "INSERT INTO alert_rules (id, name, description, event_type, conditions, severity_floor, dedup_window_seconds) "
    "VALUES (:id, :name, :description, :event_type, CAST(:conditions AS jsonb), :severity_floor, :window) "
    "ON CONFLICT (name) DO NOTHING"
)


def rule_id(name: str) -> uuid.UUID:
    return uuid.uuid5(RULE_NAMESPACE, name)


async def apply(conn: AsyncConnection) -> None:
    for rule in DEFAULT_RULES:
        await conn.execute(
            _INSERT,
            {
                "id": rule_id(rule["name"]),
                "name": rule["name"],
                "description": rule["description"],
                "event_type": rule["event_type"],
                "conditions": json.dumps(rule["conditions"]),
                "severity_floor": rule.get("severity_floor"),
                "window": rule.get("dedup_window_seconds", 86400),
            },
        )
