"""Allowlist entries: canonical values, applied at ingest (``app.intel.sink``) and retroactively (``/allowlist``).

Entry values use the IOC canonical forms (``app.intel.canonical.canonical_allowlist_value``). CIDR entries
broader than ``/8`` (IPv4) or ``/16`` (IPv6) are refused: they would silently drop a large part of all IP
intelligence.
"""

from __future__ import annotations

import ipaddress

from app.intel.canonical import InvalidIndicator, canonical_allowlist_value

MIN_CIDR_PREFIX = {4: 8, 6: 16}


def canonical_entry_value(entry_type: str, value: str) -> str:
    canonical = canonical_allowlist_value(entry_type, value)
    if entry_type == "cidr":
        network = ipaddress.ip_network(canonical)
        minimum = MIN_CIDR_PREFIX[network.version]
        if network.prefixlen < minimum:
            raise InvalidIndicator(f"CIDR range is too broad (at most /{minimum} for IPv{network.version})")
    return canonical
