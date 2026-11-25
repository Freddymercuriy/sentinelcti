"""Canonical forms for asset/observable values (shared by assets and threat-intel normalization)."""

from __future__ import annotations

import ipaddress
import re
import unicodedata

import idna

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class InvalidValue(ValueError):
    """Value cannot be canonicalized. Messages never include the input."""


def canonical_domain(value: str) -> str:
    v = unicodedata.normalize("NFKC", value).strip().rstrip(".").lower()
    if not v or len(v) > 253 or any(ch.isspace() for ch in v):
        raise InvalidValue("invalid domain name")
    try:
        ascii_name = idna.encode(v, uts46=True).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        raise InvalidValue("invalid domain name") from None
    labels = ascii_name.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels) or labels[-1].isdigit():
        raise InvalidValue("invalid domain name")
    return ascii_name


def canonical_ip(value: str, *, version: int | None = None) -> str:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        raise InvalidValue("invalid IP address") from None
    if version is not None and ip.version != version:
        raise InvalidValue(f"expected an IPv{version} address")
    return ip.compressed


def canonical_cidr(value: str) -> str:
    try:
        return ipaddress.ip_network(value.strip(), strict=False).with_prefixlen
    except ValueError:
        raise InvalidValue("invalid CIDR range") from None


def canonical_label(value: str, *, max_length: int = 200) -> str:
    v = " ".join(unicodedata.normalize("NFKC", value).split())
    if not v or len(v) > max_length or _CONTROL.search(v):
        raise InvalidValue("invalid name")
    return v


def canonical_asset_value(asset_type: str, value: str) -> str:
    if asset_type in ("domain", "hostname"):
        return canonical_domain(value)
    if asset_type == "ipv4":
        return canonical_ip(value, version=4)
    if asset_type == "ipv6":
        return canonical_ip(value, version=6)
    if asset_type == "cidr":
        return canonical_cidr(value)
    if asset_type in ("application", "brand"):
        return canonical_label(value)
    raise InvalidValue("unsupported asset type")


def canonical_cpe_token(value: str) -> str:
    """Vendor/product token in CPE style: lowercase, no spaces ("Palo Alto Networks" -> "paloaltonetworks")."""
    token = re.sub(r"[^a-z0-9._-]", "", unicodedata.normalize("NFKC", value).lower())
    if not token:
        raise InvalidValue("invalid vendor/product name")
    return token
