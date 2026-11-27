"""HIBP breach catalogue: sanitized descriptions and the ``breaches`` table upsert.

``sync_breaches`` mirrors the public ``GET /breaches`` catalogue (keyless, no personal data, so no processing
record) into ``breaches``; ``upsert_breach`` stores one entry, used when a domain search names a breach the
local catalogue does not know yet.
"""

from __future__ import annotations

import itertools
from typing import Any

import nh3
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.exposure import hibp
from app.exposure.hibp import BreachRecord, HibpClient
from app.models import Breach

ALLOWED_TAGS = frozenset({"a", "b", "strong", "em", "i", "p", "br"})
ALLOWED_ATTRIBUTES = {"a": {"href", "title"}}
LINK_REL = "noopener noreferrer"
UPSERT_BATCH = 500

_UPDATABLE = (
    "title",
    "domain",
    "breach_date",
    "added_date",
    "modified_date",
    "pwn_count",
    "data_classes",
    "is_verified",
    "is_fabricated",
    "is_sensitive",
    "is_retired",
    "is_spam_list",
    "is_malware",
    "is_stealer_log",
    "description_sanitized",
)


def sanitize_description(html: str | None) -> str | None:
    """HIBP descriptions are HTML: keep a small allowlist, absolute http(s) links only, rel=noopener."""
    if not html:
        return None
    return nh3.clean(
        html,
        tags=set(ALLOWED_TAGS),
        attributes={tag: set(attrs) for tag, attrs in ALLOWED_ATTRIBUTES.items()},
        url_schemes={"http", "https"},
        url_relative="deny",
        link_rel=LINK_REL,
    )


def _row(record: BreachRecord) -> dict[str, Any]:
    return {
        "name": record.name,
        "title": record.title,
        "domain": record.domain,
        "breach_date": record.breach_date,
        "added_date": record.added_date,
        "modified_date": record.modified_date,
        "pwn_count": record.pwn_count,
        "data_classes": list(record.data_classes),
        "is_verified": record.is_verified,
        "is_fabricated": record.is_fabricated,
        "is_sensitive": record.is_sensitive,
        "is_retired": record.is_retired,
        "is_spam_list": record.is_spam_list,
        "is_malware": record.is_malware,
        "is_stealer_log": record.is_stealer_log,
        "description_sanitized": sanitize_description(record.description),
    }


def _upsert(rows: list[dict[str, Any]]) -> Any:
    stmt = pg_insert(Breach).values(rows)
    updates: dict[str, Any] = {col: stmt.excluded[col] for col in _UPDATABLE}
    updates["updated_at"] = func.now()
    return stmt.on_conflict_do_update(index_elements=[Breach.name], set_=updates)


async def upsert_breach(session: AsyncSession, record: BreachRecord) -> Breach:
    await session.execute(_upsert([_row(record)]))
    breach = await session.get(Breach, record.name, populate_existing=True)
    assert breach is not None  # noqa: S101 - just upserted in this transaction
    return breach


async def sync_breaches(session: AsyncSession, *, client: HibpClient | None = None) -> dict[str, int]:
    """Upsert the whole HIBP catalogue; returns counts ``{fetched, created, updated}``. The caller commits."""
    if client is None:
        async with hibp.open_client() as keyless:
            records = await keyless.breaches()
    else:
        records = await client.breaches()
    by_name = {r.name: r for r in records}
    existing = set((await session.scalars(select(Breach.name))).all())
    for chunk in itertools.batched((_row(r) for r in by_name.values()), UPSERT_BATCH):
        await session.execute(_upsert(list(chunk)))
    created = len(by_name.keys() - existing)
    return {"fetched": len(by_name), "created": created, "updated": len(by_name) - created}
