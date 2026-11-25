"""abuse.ch URLhaus: recent malware URLs (https://urlhaus-api.abuse.ch/, "Query recent URLs").

``GET /v1/urls/recent/`` (optionally ``/limit/<n>/``, max 1000, past 3 days) with the ``Auth-Key`` header.
Mapping: ``threat`` -> threat type, ``tags`` -> tags (non-generic tags also -> malware families),
``url_status == offline`` -> TTL override of 7 days, ``id`` -> source_ref. Dropped (data minimization):
``reporter``, ``larted``, ``blacklists``. Cursor ``{"last_id": n}`` skips entries ingested by earlier runs.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, ClassVar

from app.feeds.base import Batch, FeedContext, IndicatorObservation, register_connector
from app.intel.connectors.common import (
    abusech_has_results,
    as_int,
    as_str_tuple,
    batches,
    fetch_json,
    parse_timestamp,
    require_api_key,
)

OFFLINE_TTL_SECONDS = 7 * 86400

# URLhaus tags that describe file type, architecture or role rather than a malware family.
GENERIC_TAGS = frozenset(
    """
    32-bit 64-bit 32bit 64bit aarch64 arc arm arm4 arm5 arm6 arm7 arm64 i486 i586 i686 m68k mips mips64 mipsel mpsl
    powerpc ppc sh sh4 sparc spc x86 x86-64 x86_64 amd64 elf exe dll msi lnk iso img vhd zip rar 7z gz tar cab doc docx
    docm xls xlsx xlsm ppt pptx rtf pdf js jse vbs vbe wsf hta ps1 bat cmd apk jar html htm php py sh bash ascii
    base64 encoded encrypted geofenced opendir signed unsigned powershell payload dropper downloader loader malware
    botnet stealer infostealer rat trojan backdoor ransomware miner coinminer cryptominer spam phishing c2 cc
    """.split()
)


def _observation(record: dict[str, Any]) -> IndicatorObservation | None:
    url = record.get("url")
    if not isinstance(url, str) or not url.strip():
        return None
    added = parse_timestamp(record.get("date_added"))
    tags = as_str_tuple(record.get("tags"))
    threat = record.get("threat")
    status = record.get("url_status")
    context = {"url_status": status, "reference": record.get("urlhaus_reference")}
    return IndicatorObservation(
        type="url",
        value=url.strip(),
        first_seen=added,
        last_seen=added,
        source_ref=str(record.get("id")),
        threat_types=(threat,) if isinstance(threat, str) and threat else (),
        tags=tags,
        malware_families=tuple(t for t in tags if t.lower() not in GENERIC_TAGS),
        ttl_seconds=OFFLINE_TTL_SECONDS if status == "offline" else None,
        context={k: v for k, v in context.items() if isinstance(v, str) and v},
    )


@register_connector
class UrlhausConnector:
    key: ClassVar[str] = "urlhaus"
    url: ClassVar[str] = "https://urlhaus-api.abuse.ch/v1/urls/recent/"

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        auth_key = require_api_key(ctx, "URLhaus")
        url = self.url
        limit = as_int(ctx.config.get("limit"))
        if limit:
            url = f"{url}limit/{max(1, min(limit, 1000))}/"
        data = await fetch_json(ctx, "URLhaus", "GET", url, headers={"Auth-Key": auth_key})
        records = (data.get("urls") or []) if abusech_has_results(data, "URLhaus") else []
        last_id = as_int(ctx.cursor.get("last_id")) or 0
        max_id = last_id
        found: list[IndicatorObservation] = []
        for record in records:
            record_id = as_int(record.get("id")) if isinstance(record, dict) else None
            if record_id is None or record_id <= last_id:
                continue
            max_id = max(max_id, record_id)
            observation = _observation(record)
            if observation is not None:
                found.append(observation)
        for batch in batches(found, {"last_id": max_id} if max_id > last_id else None):
            yield batch
