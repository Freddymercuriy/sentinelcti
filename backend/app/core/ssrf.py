"""SSRF guard for destinations that users configure (webhooks, SIEM endpoints, reset hooks).

Rules: https only (http only when explicitly allowed), no credentials in the URL, the host must resolve,
and every resolved address must be publicly routable unless the host is on the admin allowlist
(``SENTINEL_OUTBOUND_ALLOW_PRIVATE_HOSTS``). Validate at save time *and* right before sending; the egress
proxy is the second layer against DNS rebinding.

``.onion`` names are refused before any lookup (RFC 7686 section 2: software that does not implement Tor should
return an error and not query DNS, which would leak the name to the resolver). Only the darkweb worker reaches onion
services, through Tor (``app.regional.darkweb``).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.config import get_settings

Resolver = Callable[[str], Awaitable[list[str]]]

_EXTRA_BLOCKED = tuple(
    ipaddress.ip_network(n)
    for n in (
        "100.64.0.0/10",  # carrier-grade NAT
        "192.0.0.0/24",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "240.0.0.0/4",
        "2001:db8::/32",
        "64:ff9b::/96",
    )
)


class UnsafeDestination(ValueError):
    """The destination is not allowed for outbound traffic."""


@dataclass(frozen=True)
class Target:
    url: str | None
    scheme: str
    host: str
    port: int
    addresses: list[str]


def is_public_address(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local:
        return False
    if any(ip in net for net in _EXTRA_BLOCKED):
        return False
    return ip.is_global


async def system_resolve(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


async def _check_host(host: str, allowed_private_hosts: Iterable[str] | None, resolve: Resolver | None) -> list[str]:
    host_l = host.lower().rstrip(".")
    if host_l == "onion" or host_l.endswith(".onion"):  # never looked up, never named in the error either
        raise UnsafeDestination("onion addresses are never resolved; only the darkweb worker reaches them, over Tor")
    allowed = {h.lower().rstrip(".") for h in (allowed_private_hosts or [])}
    try:
        addresses = await (resolve or system_resolve)(host_l)
    except (OSError, UnicodeError):
        raise UnsafeDestination(f"cannot resolve host {host_l!r}") from None
    if not addresses:
        raise UnsafeDestination(f"cannot resolve host {host_l!r}")
    if host_l in allowed:
        return list(addresses)
    if any(not is_public_address(a) for a in addresses):
        raise UnsafeDestination(f"host {host_l!r} resolves to a non-public address")
    return list(addresses)


async def validate_url(
    url: str,
    *,
    allow_http: bool = False,
    allowed_private_hosts: Iterable[str] | None = None,
    resolve: Resolver | None = None,
) -> Target:
    if allowed_private_hosts is None:
        allowed_private_hosts = get_settings().outbound_allow_private_hosts
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        raise UnsafeDestination("malformed URL") from None
    scheme = parts.scheme.lower()
    if scheme != "https" and not (scheme == "http" and allow_http):
        raise UnsafeDestination("only https URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise UnsafeDestination("credentials in URL are not allowed")
    host = parts.hostname
    if not host:
        raise UnsafeDestination("URL has no host")
    addresses = await _check_host(host, allowed_private_hosts, resolve)
    default_port = 443 if scheme == "https" else 80
    return Target(url=url, scheme=scheme, host=host, port=port or default_port, addresses=addresses)


async def validate_host_port(
    host: str,
    port: int,
    *,
    allowed_private_hosts: Iterable[str] | None = None,
    resolve: Resolver | None = None,
) -> Target:
    if not 1 <= int(port) <= 65535:
        raise UnsafeDestination("port must be between 1 and 65535")
    if allowed_private_hosts is None:
        allowed_private_hosts = get_settings().outbound_allow_private_hosts
    addresses = await _check_host(host, allowed_private_hosts, resolve)
    return Target(url=None, scheme="tcp", host=host, port=int(port), addresses=addresses)
