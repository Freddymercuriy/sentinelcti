"""CISA Known Exploited Vulnerabilities connector (keyless; the full catalogue is fetched every run).

https://www.cisa.gov/known-exploited-vulnerabilities-catalog — JSON fields used: ``cveID``,
``vendorProject``, ``product``, ``vulnerabilityName``, ``dateAdded``, ``dueDate``,
``knownRansomwareCampaignUse``, ``requiredAction``, ``cwes`` and ``shortDescription`` (``description`` is
only a fallback). ``notes`` (free text and URLs) is dropped.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from app.feeds.base import Batch, FeedContext, VulnerabilityObservation
from app.vulns.common import (
    FeedFormatError,
    Sleep,
    clean_text,
    cwe_ids,
    get_json,
    normalize_cve_id,
    parse_date,
)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BATCH_SIZE = 2000


def parse_kev_entry(entry: Any) -> VulnerabilityObservation | None:
    if not isinstance(entry, dict):
        return None
    cve_id = normalize_cve_id(entry.get("cveID"))
    if not cve_id:
        return None
    ransomware = clean_text(entry.get("knownRansomwareCampaignUse"))
    return VulnerabilityObservation(
        cve_id=cve_id,
        description=clean_text(entry.get("shortDescription")) or clean_text(entry.get("description")),
        cwe_ids=cwe_ids(entry.get("cwes") or ()) or None,
        kev=True,
        kev_date_added=parse_date(entry.get("dateAdded")),
        kev_due_date=parse_date(entry.get("dueDate")),
        kev_ransomware=ransomware.capitalize() if ransomware else None,
        kev_required_action=clean_text(entry.get("requiredAction")),
        kev_vendor=clean_text(entry.get("vendorProject")),
        kev_product=clean_text(entry.get("product")),
        kev_name=clean_text(entry.get("vulnerabilityName")),
    )


class CisaKevConnector:
    key: ClassVar[str] = "cisa_kev"

    def __init__(self, *, url: str = KEV_URL, batch_size: int = BATCH_SIZE, sleep: Sleep = asyncio.sleep) -> None:
        self.url = url
        self.batch_size = batch_size
        self._sleep = sleep

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        doc = await get_json(ctx.client, self.url, headers={"Accept": "application/json"}, sleep=self._sleep)
        entries = doc.get("vulnerabilities") if isinstance(doc, dict) else None
        if not isinstance(entries, list):
            raise FeedFormatError("KEV catalogue has no 'vulnerabilities' list")
        if not entries:
            raise FeedFormatError("KEV catalogue is empty")
        cursor = {
            "catalog_version": clean_text(doc.get("catalogVersion")),
            "date_released": clean_text(doc.get("dateReleased")),
            "count": len(entries),
        }
        for start in range(0, len(entries), self.batch_size):
            chunk = entries[start : start + self.batch_size]
            observations = [obs for obs in map(parse_kev_entry, chunk) if obs is not None]
            last = start + self.batch_size >= len(entries)
            yield Batch(vulnerabilities=observations, fetched=len(chunk), cursor=cursor if last else None)
