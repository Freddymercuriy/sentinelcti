"""abuse.ch ThreatFox: recent IOCs (https://threatfox.abuse.ch/api/, "Query recent IOCs").

``POST /api/v1/`` JSON ``{"query": "get_iocs", "days": 1}`` with the ``Auth-Key`` header.
``ioc_type`` mapping: ``ip:port`` -> ipv4/ipv6 (port in the context), ``domain``, ``url``, ``md5_hash``,
``sha1_hash``, ``sha256_hash``; other types are skipped. ``threat_type`` -> threat type, ``malware_printable``
-> family ("Unknown malware" ignored), ``confidence_level`` -> confidence, ``tags`` -> tags, ``id`` ->
source_ref. Dropped (data minimization): ``reporter``, ``reference`` (frequently a researcher's social-media
post) and comments; the Malpedia link is kept as the reference. Cursor ``{"last_id": n}``.
"""

from __future__ import annotations

import ipaddress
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

TYPE_MAP = {"domain": "domain", "url": "url", "md5_hash": "md5", "sha1_hash": "sha1", "sha256_hash": "sha256"}
_UNKNOWN = frozenset({"unknown", "unknown malware"})


def split_ip_port(value: str) -> tuple[str, str, int | None] | None:
    """``1.2.3.4:443`` / ``[2001:db8::1]:443`` -> (ipv4|ipv6, address, port)."""
    text = value.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.removeprefix(":")
    else:
        host, sep, port = text.rpartition(":")
        if not sep or ":" in host:
            host, port = text, ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    number = int(port) if port.isdigit() and 0 < int(port) <= 65535 else None
    return ("ipv4" if ip.version == 4 else "ipv6"), host, number


def _observation(record: dict[str, Any]) -> IndicatorObservation | None:
    raw = record.get("ioc")
    ioc_type = record.get("ioc_type")
    if not isinstance(raw, str) or not raw.strip():
        return None
    context: dict[str, Any] = {}
    if ioc_type == "ip:port":
        parsed = split_ip_port(raw)
        if parsed is None:
            return None
        kind, value, port = parsed
        if port is not None:
            context["port"] = port
    elif ioc_type in TYPE_MAP:
        kind, value = TYPE_MAP[ioc_type], raw.strip()
    else:
        return None
    malware = record.get("malware")
    if isinstance(malware, str) and malware and malware.lower() not in _UNKNOWN:
        context["malware"] = malware
    if isinstance(record.get("malware_malpedia"), str):
        context["reference"] = record["malware_malpedia"]
    family = record.get("malware_printable")
    threat = record.get("threat_type")
    return IndicatorObservation(
        type=kind,  # type: ignore[arg-type]
        value=value,
        first_seen=parse_timestamp(record.get("first_seen")),
        last_seen=parse_timestamp(record.get("last_seen")),
        confidence=as_int(record.get("confidence_level")),
        source_ref=str(record.get("id")),
        threat_types=(threat,) if isinstance(threat, str) and threat else (),
        malware_families=(family,) if isinstance(family, str) and family.lower() not in _UNKNOWN else (),
        tags=as_str_tuple(record.get("tags")),
        context=context,
    )


@register_connector
class ThreatFoxConnector:
    key: ClassVar[str] = "threatfox"
    url: ClassVar[str] = "https://threatfox-api.abuse.ch/api/v1/"

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        auth_key = require_api_key(ctx, "ThreatFox")
        days = max(1, min(as_int(ctx.config.get("days")) or 1, 7))
        data = await fetch_json(
            ctx, "ThreatFox", "POST", self.url, json={"query": "get_iocs", "days": days}, headers={"Auth-Key": auth_key}
        )
        records = (data.get("data") or []) if abusech_has_results(data, "ThreatFox") else []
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
