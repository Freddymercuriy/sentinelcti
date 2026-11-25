"""MISP: IDS-flagged attributes via ``POST {base_url}/attributes/restSearch``.

Body ``{"returnFormat": "json", "to_ids": true, "timestamp": <cursor or "1d">, "limit", "page",
"includeEventTags": true}`` with ``Authorization: <key>``. ``config.base_url`` is user-configured, so it must
pass ``app.core.ssrf.validate_url`` (https, no credentials, public address unless allow-listed) right before
the requests; redirects are never followed.

Types: ip-dst, ip-src, domain, hostname, url, md5, sha1, sha256 and the composites ip-dst|port, ip-src|port,
hostname|port, domain|ip (two observations) and filename|<hash> (the file name is dropped). Everything else
(e-mail addresses, AS numbers, ...) is skipped. TLP comes from ``tlp:*`` tags (most restrictive wins);
``tlp:red`` attributes are skipped unless ``config.allow_tlp_red`` is true. ATT&CK ids and malware families are
read from galaxy tags; plain tags are copied. Dropped (data minimization): comments, event info, org data.
Cursor ``{"timestamp": max attribute timestamp}`` is only emitted with the final batch.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from app.core.ssrf import Resolver, UnsafeDestination, validate_url
from app.feeds.base import Batch, FeedContext, IndicatorObservation, register_connector
from app.intel.connectors.common import (
    MAX_BATCH,
    ConnectorError,
    as_int,
    fetch_json,
    most_restrictive,
    normalize_tlp,
    parse_timestamp,
    require_api_key,
)

SIMPLE_TYPES = {
    "ip-dst": "ip",
    "ip-src": "ip",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
}
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_FAMILY_TAG = re.compile(
    r'^misp-galaxy:(?:malpedia|mitre-malware|mitre-tool|ransomware|botnet|rat|stealer|banker|backdoor|tool)="(.+)"$',
    re.IGNORECASE,
)


def _ip_type(value: str) -> str:
    return "ipv6" if ":" in value else "ipv4"


def _port(value: str) -> dict[str, int]:
    return {"port": int(value)} if value.isdigit() and 0 < int(value) <= 65535 else {}


def split_attribute(attribute_type: str, value: str) -> list[tuple[str, str, dict[str, Any]]]:
    """(ioc type, value, extra context) for each indicator inside a (possibly composite) MISP attribute."""
    value = value.strip()
    if attribute_type in SIMPLE_TYPES:
        kind = SIMPLE_TYPES[attribute_type]
        return [(_ip_type(value) if kind == "ip" else kind, value, {})]
    left, _, right = value.partition("|")
    if attribute_type in ("ip-dst|port", "ip-src|port"):
        return [(_ip_type(left), left, _port(right))]
    if attribute_type == "hostname|port":
        return [("domain", left, _port(right))]
    if attribute_type == "domain|ip":
        return [("domain", left, {}), (_ip_type(right), right, {})]
    if attribute_type in ("filename|md5", "filename|sha1", "filename|sha256"):
        return [(attribute_type.split("|", 1)[1], right, {})]
    return []


def _tag_names(attribute: dict[str, Any]) -> list[str]:
    tags = list(attribute.get("Tag") or [])
    event = attribute.get("Event")
    if isinstance(event, dict):
        tags.extend(event.get("Tag") or [])
    names = [t.get("name") for t in tags if isinstance(t, dict)]
    return list(dict.fromkeys(n.strip() for n in names if isinstance(n, str) and n.strip()))


def attribute_observations(attribute: dict[str, Any], *, allow_tlp_red: bool) -> list[IndicatorObservation]:
    if attribute.get("deleted") in (True, 1, "1"):
        return []
    value = attribute.get("value")
    parts = split_attribute(str(attribute.get("type")), value) if isinstance(value, str) else []
    if not parts:
        return []
    tags = _tag_names(attribute)
    tlp = most_restrictive(normalize_tlp(t) for t in tags if t.lower().startswith("tlp:"))
    if tlp == "red" and not allow_tlp_red:
        return []
    techniques = tuple(
        dict.fromkeys(t for tag in tags if "mitre-attack-pattern" in tag.lower() for t in _TECHNIQUE.findall(tag))
    )
    families = tuple(dict.fromkeys(m.group(1).split(" - ")[0].strip() for tag in tags if (m := _FAMILY_TAG.match(tag))))
    plain_tags = tuple(
        t for t in tags if not t.lower().startswith(("tlp:", "misp-galaxy:")) and "=" not in t and '"' not in t
    )
    stamp = parse_timestamp(attribute.get("timestamp"))
    first = parse_timestamp(attribute.get("first_seen")) or stamp
    last = parse_timestamp(attribute.get("last_seen")) or stamp
    event = attribute.get("Event")
    if not isinstance(event, dict):
        event = {}
    source_ref = event.get("uuid") or attribute.get("event_uuid") or attribute.get("event_id")
    category = attribute.get("category")
    base_context = {"category": category, "misp_type": attribute.get("type"), "event_id": attribute.get("event_id")}
    return [
        IndicatorObservation(
            type=kind,  # type: ignore[arg-type]
            value=part,
            first_seen=first,
            last_seen=last,
            source_ref=str(source_ref) if source_ref else None,
            threat_types=("payload_delivery",) if category == "Payload delivery" else (),
            malware_families=families,
            tags=plain_tags,
            attack_techniques=techniques,
            tlp=tlp,
            context={**{k: v for k, v in base_context.items() if isinstance(v, str) and v}, **extra},
        )
        for kind, part, extra in parts
        if part
    ]


@register_connector
class MispConnector:
    key: ClassVar[str] = "misp"

    def __init__(self, resolve: Resolver | None = None) -> None:
        self._resolve = resolve

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        api_key = require_api_key(ctx, "MISP")
        base_url = str(ctx.config.get("base_url") or "").strip().rstrip("/")
        if not base_url:
            raise ConnectorError("MISP: base_url is not configured")
        try:
            await validate_url(base_url, resolve=self._resolve)
        except UnsafeDestination as exc:
            raise ConnectorError(f"MISP: base_url is not an allowed destination ({exc})") from None
        url = f"{base_url}/attributes/restSearch"
        page_size = max(1, min(as_int(ctx.config.get("page_size")) or 500, 5000))
        max_pages = as_int(ctx.config.get("max_pages")) or 20
        allow_red = bool(ctx.config.get("allow_tlp_red", False))
        cursor_ts = as_int(ctx.cursor.get("timestamp"))
        headers = {"Authorization": api_key, "Accept": "application/json", "Content-Type": "application/json"}
        newest: int | None = None
        pending: list[IndicatorObservation] = []
        for page in range(1, max_pages + 1):
            body = {
                "returnFormat": "json",
                "to_ids": True,
                "timestamp": str(cursor_ts) if cursor_ts else "1d",
                "limit": page_size,
                "page": page,
                "includeEventTags": True,
            }
            data = await fetch_json(ctx, "MISP", "POST", url, json=body, headers=headers)
            response = data.get("response") if isinstance(data, dict) else None
            attributes = response.get("Attribute") if isinstance(response, dict) else None
            if not isinstance(attributes, list) or not attributes:
                break
            for attribute in attributes:
                if not isinstance(attribute, dict):
                    continue
                stamp = as_int(attribute.get("timestamp"))
                if stamp is not None and (newest is None or stamp > newest):
                    newest = stamp
                pending.extend(attribute_observations(attribute, allow_tlp_red=allow_red))
                while len(pending) >= MAX_BATCH:
                    yield Batch(indicators=pending[:MAX_BATCH])
                    pending = pending[MAX_BATCH:]
            if len(attributes) < page_size:
                break
        yield Batch(indicators=pending, cursor={"timestamp": newest} if newest is not None else None)
