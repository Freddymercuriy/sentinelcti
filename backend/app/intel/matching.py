"""In-memory matchers built once per batch/request (no per-IOC queries).

* ``AllowlistMatcher``: ipv4/ipv6 exact, cidr containment, domain exact, domain_suffix (the domain or any
  subdomain, for domain IOCs and URL hosts), url exact, url_prefix, hashes exact.
* ``AssetMatcher``: an IOC hits an organization asset when an IP equals an ipv4/ipv6 asset or lies inside a
  cidr asset, or when a domain (or a URL host) equals or is a subdomain of a domain/hostname asset.
Values are expected in canonical form (see ``app.intel.canonical``).
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from app.intel.canonical import InvalidIndicator, parent_domains, url_host

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _ip(value: str) -> Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _host_of(ioc_type: str, value: str) -> tuple[str, str] | None:
    """(kind, host) for network IOCs: kind is ``ip`` or ``domain``; ``None`` for hashes."""
    if ioc_type in ("ipv4", "ipv6"):
        return "ip", value
    if ioc_type == "domain":
        return "domain", value
    if ioc_type == "url":
        try:
            host = url_host(value)
        except InvalidIndicator:
            return None
        return ("ip", host) if _ip(host) is not None else ("domain", host)
    return None


class AllowlistMatcher:
    def __init__(self, entries: Iterable[tuple[Any, str, str]]) -> None:
        self._exact: dict[tuple[str, str], list[Any]] = defaultdict(list)
        self._suffix: dict[str, list[Any]] = defaultdict(list)
        self._networks: list[tuple[Network, Any]] = []
        self._prefixes: list[tuple[str, Any]] = []
        for entry_id, entry_type, value in entries:
            if entry_type == "cidr":
                try:
                    self._networks.append((ipaddress.ip_network(value, strict=False), entry_id))
                except ValueError:
                    continue
            elif entry_type == "domain_suffix":
                self._suffix[value].append(entry_id)
            elif entry_type == "url_prefix":
                self._prefixes.append((value, entry_id))
            else:
                self._exact[(entry_type, value)].append(entry_id)

    def __bool__(self) -> bool:
        return bool(self._exact or self._suffix or self._networks or self._prefixes)

    def match(self, ioc_type: str, value: str) -> list[Any]:
        hits: list[Any] = list(self._exact.get((ioc_type, value), ()))
        if ioc_type in ("ipv4", "ipv6") and self._networks:
            ip = _ip(value)
            if ip is not None:
                hits.extend(eid for net, eid in self._networks if ip.version == net.version and ip in net)
        if ioc_type in ("domain", "url") and self._suffix:
            host = _host_of(ioc_type, value)
            if host is not None and host[0] == "domain":
                for parent in parent_domains(host[1]):
                    hits.extend(self._suffix.get(parent, ()))
        if ioc_type == "url":
            hits.extend(eid for prefix, eid in self._prefixes if value.startswith(prefix))
        return list(dict.fromkeys(hits))


class AssetMatcher:
    def __init__(self, assets: Iterable[tuple[Any, str, str]]) -> None:
        self._ips: dict[str, list[Any]] = defaultdict(list)
        self._networks: list[tuple[Network, Any]] = []
        self._domains: dict[str, list[Any]] = defaultdict(list)
        for asset_id, asset_type, value in assets:
            if asset_type in ("ipv4", "ipv6"):
                ip = _ip(value)
                if ip is not None:
                    self._ips[ip.compressed].append(asset_id)
            elif asset_type == "cidr":
                try:
                    self._networks.append((ipaddress.ip_network(value, strict=False), asset_id))
                except ValueError:
                    continue
            elif asset_type in ("domain", "hostname"):
                self._domains[value.lower().rstrip(".")].append(asset_id)

    def __bool__(self) -> bool:
        return bool(self._ips or self._networks or self._domains)

    def match(self, ioc_type: str, value: str) -> list[Any]:
        host = _host_of(ioc_type, value)
        if host is None:
            return []
        kind, name = host
        hits: list[Any] = []
        if kind == "ip":
            ip = _ip(name)
            if ip is None:
                return []
            hits.extend(self._ips.get(ip.compressed, ()))
            hits.extend(aid for net, aid in self._networks if ip.version == net.version and ip in net)
        else:
            for parent in parent_domains(name):
                hits.extend(self._domains.get(parent, ()))
        return list(dict.fromkeys(hits))
