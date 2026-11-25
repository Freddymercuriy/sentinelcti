"""AlienVault OTX: subscribed pulses (DirectConnect API, ``/api/v1/pulses/subscribed``).

``GET ?modified_since=<cursor>&limit=50&page=N`` with the ``X-OTX-API-KEY`` header; pages are requested by
number (the ``next`` link is only used as an end marker, never followed). Indicator types: IPv4, IPv6,
domain, hostname (-> domain), URL, FileHash-MD5/SHA1/SHA256; e-mail, CIDR and every other type are dropped,
as are inactive indicators. Pulse ``tlp`` (TLP 1.0 ``white`` -> ``clear``), ``tags``, ``malware_families``
and ``attack_ids`` (technique ids only) apply to each indicator; ``role`` maps to a threat type.
Dropped (data minimization): author names, pulse/indicator titles and descriptions, references.

Cursor ``{"modified_since": max pulse modified}`` is only emitted with the final batch, so an interrupted run
never skips older pages; the first run looks back ``initial_lookback_days`` (default 1).
"""

from __future__ import annotations

import datetime as dt
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from app.core.attack_map import is_technique_id
from app.feeds.base import Batch, FeedContext, IndicatorObservation, register_connector
from app.intel.connectors.common import (
    MAX_BATCH,
    as_int,
    as_str_tuple,
    fetch_json,
    normalize_tlp,
    parse_timestamp,
    require_api_key,
)

TYPE_MAP = {
    "IPv4": "ipv4",
    "IPv6": "ipv6",
    "domain": "domain",
    "hostname": "domain",
    "URL": "url",
    "FileHash-MD5": "md5",
    "FileHash-SHA1": "sha1",
    "FileHash-SHA256": "sha256",
}
ROLE_THREAT_TYPES = {
    "c2": "botnet_cc",
    "command_and_control": "botnet_cc",
    "malware_hosting": "payload_delivery",
    "phishing": "phishing",
}
PAGE_SIZE = 50


def _names(values: Any, *keys: str) -> tuple[str, ...]:
    out: list[str] = []
    for item in values or ():
        if isinstance(item, dict):
            item = next((item[k] for k in keys if isinstance(item.get(k), str) and item[k]), None)
        if isinstance(item, str) and item.strip():
            out.append(item.strip())
    return tuple(dict.fromkeys(out))


def pulse_observations(pulse: dict[str, Any]) -> list[IndicatorObservation]:
    pulse_id = str(pulse.get("id") or "")
    tlp = normalize_tlp(pulse.get("tlp") or pulse.get("TLP"))
    tags = as_str_tuple(pulse.get("tags"))
    families = _names(pulse.get("malware_families"), "display_name", "name", "id")
    techniques = tuple(t.upper() for t in _names(pulse.get("attack_ids"), "id") if is_technique_id(t.upper()))
    found: list[IndicatorObservation] = []
    for indicator in pulse.get("indicators") or ():
        if not isinstance(indicator, dict) or indicator.get("is_active") in (0, False, "0"):
            continue
        ioc_type = TYPE_MAP.get(str(indicator.get("type")))
        value = indicator.get("indicator")
        if ioc_type is None or not isinstance(value, str) or not value.strip():
            continue
        created = parse_timestamp(indicator.get("created"))
        role = str(indicator.get("role") or "").strip().lower()
        threat = ROLE_THREAT_TYPES.get(role)
        found.append(
            IndicatorObservation(
                type=ioc_type,  # type: ignore[arg-type]
                value=value.strip(),
                first_seen=created,
                last_seen=created,
                source_ref=pulse_id or None,
                threat_types=(threat,) if threat else (),
                malware_families=families,
                tags=tags,
                attack_techniques=techniques,
                tlp=tlp,
                context={"role": role[:64]} if role else {},
            )
        )
    return found


@register_connector
class OtxConnector:
    key: ClassVar[str] = "otx"
    url: ClassVar[str] = "https://otx.alienvault.com/api/v1/pulses/subscribed"

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        api_key = require_api_key(ctx, "OTX")
        since = ctx.cursor.get("modified_since")
        if not isinstance(since, str) or not since:
            lookback = as_int(ctx.config.get("initial_lookback_days")) or 1
            since = (ctx.now - dt.timedelta(days=lookback)).strftime("%Y-%m-%dT%H:%M:%S")
        max_pages = as_int(ctx.config.get("max_pages")) or 20
        newest: tuple[dt.datetime, str] | None = None
        pending: list[IndicatorObservation] = []
        for page in range(1, max_pages + 1):
            data = await fetch_json(
                ctx,
                "OTX",
                "GET",
                self.url,
                params={"modified_since": since, "limit": PAGE_SIZE, "page": page},
                headers={"X-OTX-API-KEY": api_key},
            )
            pulses = data.get("results") if isinstance(data, dict) else None
            if not isinstance(pulses, list) or not pulses:
                break
            for pulse in pulses:
                if not isinstance(pulse, dict):
                    continue
                modified_raw = pulse.get("modified")
                modified = parse_timestamp(modified_raw)
                if modified is not None and isinstance(modified_raw, str) and (newest is None or modified > newest[0]):
                    newest = (modified, modified_raw)
                pending.extend(pulse_observations(pulse))
                while len(pending) >= MAX_BATCH:
                    yield Batch(indicators=pending[:MAX_BATCH])
                    pending = pending[MAX_BATCH:]
            if not data.get("next"):
                break
        yield Batch(indicators=pending, cursor={"modified_since": newest[1]} if newest else None)
