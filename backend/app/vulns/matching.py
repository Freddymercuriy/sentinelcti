"""CVE-to-asset matching against the software inventory (``asset_software``).

Rules:
* Vendor/product names compare as canonical CPE tokens with separators ignored (``pan-os`` == ``PAN_OS``).
* Only ``vulnerable: true`` CPE criteria count; platform-only entries (``vulnerable: false``) never match.
* Software with a known version matches as ``cpe`` only when the version is inside the criteria range or equal
  to the criteria version. Software without a version matches as ``vendor_product`` (needs review).
* CVEs without usable CPE criteria (KEV-only) match on the canonical KEV vendor/product, as ``vendor_product``.
* ``vulnerability_matches`` is unique per (cve, asset); each *new* row emits ``vuln.asset_match`` once and
  analyst decisions (status) are never overwritten.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import emit
from app.db import get_sessionmaker
from app.models import AssetSoftware, Vulnerability, VulnerabilityMatch, utcnow
from app.vulns.cpe import match_key, parse_cpe23, range_text, software_version, version_matches
from app.vulns.payloads import match_payload

logger = logging.getLogger(__name__)

REMATCH_WINDOW = dt.timedelta(days=120)
MAX_MATCHED_ON = 500
_INSERT_CHUNK = 1000

Inventory = dict[tuple[str, str], list["InventoryItem"]]


@dataclass(frozen=True)
class InventoryItem:
    asset_id: uuid.UUID
    version: str | None
    label: str  # "vendor:product" as stored


async def load_inventory(session: AsyncSession) -> Inventory:
    rows = await session.execute(
        select(
            AssetSoftware.asset_id,
            AssetSoftware.vendor,
            AssetSoftware.product,
            AssetSoftware.version,
            AssetSoftware.cpe23,
        )
    )
    inventory: Inventory = defaultdict(list)
    for asset_id, vendor, product, version, cpe23 in rows:
        vendor_key, product_key = match_key(vendor), match_key(product)
        if vendor_key and product_key:
            item = InventoryItem(asset_id, software_version(version, cpe23), f"{vendor}:{product}")
            inventory[(vendor_key, product_key)].append(item)
    return dict(inventory)


def find_matches(row: Vulnerability, inventory: Inventory) -> dict[uuid.UUID, tuple[str, str]]:
    """``asset_id -> (match_type, matched_on)``; a ``cpe`` match beats a ``vendor_product`` one."""
    found: dict[uuid.UUID, tuple[str, str]] = {}
    criteria = [
        (entry, cpe)
        for entry in row.cpe_criteria or ()
        if isinstance(entry, dict) and entry.get("vulnerable")
        for cpe in [parse_cpe23(entry.get("criteria"))]
        if cpe is not None
    ]
    if criteria:
        for entry, cpe in criteria:
            vendor_key, product_key = match_key(cpe.vendor), match_key(cpe.product)
            if not vendor_key or not product_key:
                continue
            for item in inventory.get((vendor_key, product_key), ()):
                if item.version is None:
                    candidate = ("vendor_product", item.label)
                elif version_matches(entry, item.version):
                    candidate = ("cpe", f"{entry['criteria']} {range_text(entry)}".strip())
                else:
                    continue
                current = found.get(item.asset_id)
                if current is None or (current[0] == "vendor_product" and candidate[0] == "cpe"):
                    found[item.asset_id] = candidate
        return found
    vendor_key, product_key = match_key(row.kev_vendor), match_key(row.kev_product)
    if vendor_key and product_key:
        for item in inventory.get((vendor_key, product_key), ()):
            found.setdefault(item.asset_id, ("vendor_product", f"kev:{item.label}"))
    return found


def _chunks[T](items: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


async def match_vulnerabilities(
    session: AsyncSession,
    rows: Sequence[Vulnerability],
    *,
    now: dt.datetime,
    inventory: Inventory | None = None,
) -> int:
    """Insert new matches for ``rows`` (in the caller's transaction); returns how many were created."""
    if not rows:
        return 0
    if inventory is None:
        inventory = await load_inventory(session)
    if not inventory:
        return 0
    by_id = {row.cve_id: row for row in rows}
    values: list[dict[str, Any]] = []
    for row in rows:
        for asset_id, (match_type, matched_on) in find_matches(row, inventory).items():
            values.append(
                {
                    "id": uuid.uuid4(),
                    "cve_id": row.cve_id,
                    "asset_id": asset_id,
                    "match_type": match_type,
                    "matched_on": matched_on[:MAX_MATCHED_ON],
                    "status": "open",
                    "first_matched_at": now,
                    "created_at": now,
                    "updated_at": now,
                }
            )
    created = 0
    for chunk in _chunks(values, _INSERT_CHUNK):
        stmt = (
            pg_insert(VulnerabilityMatch)
            .values(list(chunk))
            .on_conflict_do_nothing(index_elements=["cve_id", "asset_id"])
            .returning(VulnerabilityMatch.cve_id, VulnerabilityMatch.asset_id, VulnerabilityMatch.match_type)
        )
        for cve_id, asset_id, match_type in (await session.execute(stmt)).all():
            await emit(
                session,
                "vuln.asset_match",
                entity_type="vulnerability",
                entity_id=cve_id,
                payload=match_payload(by_id[cve_id], asset_id, match_type),
            )
            created += 1
    return created


async def rematch_recent(*, now: dt.datetime | None = None, chunk_size: int = 500) -> int:
    """Daily job: re-match KEV CVEs and CVEs modified in the last 120 days against today's inventory."""
    now = now or utcnow()
    created = 0
    async with get_sessionmaker()() as session:
        inventory = await load_inventory(session)
        if not inventory:
            return 0
        ids = list(
            (
                await session.execute(
                    select(Vulnerability.cve_id)
                    .where(or_(Vulnerability.kev.is_(True), Vulnerability.last_modified >= now - REMATCH_WINDOW))
                    .order_by(Vulnerability.cve_id)
                )
            ).scalars()
        )
        for chunk in _chunks(ids, chunk_size):
            rows = list((await session.execute(select(Vulnerability).where(Vulnerability.cve_id.in_(chunk)))).scalars())
            created += await match_vulnerabilities(session, rows, now=now, inventory=inventory)
            await session.commit()
            session.expunge_all()
    logger.info("vulnerability re-match finished", extra={"checked": len(ids), "new_matches": created})
    return created
