"""Canonical forms for threat-intel observables.

``canonicalize(type, value)`` refangs the input and returns the single canonical spelling used for the
deterministic IOC id (``uuid5(NS, type + ":" + value)``), dedupe and allowlist/asset matching:

* IPs: compressed form; only globally routable addresses survive (no private, loopback, link-local,
  multicast, reserved, CGNAT, documentation or unspecified ranges; IPv4-mapped IPv6 is judged by the
  embedded IPv4 address). Zone ids and leading-zero octets are rejected.
* Domains: lowercase, no trailing dot, IDNA (UTS46) A-labels, LDH labels <= 63, total <= 253, at least one
  dot and a non-numeric TLD.
* URLs: http/https/ftp only; host canonicalized as a domain or global IP (IPv6 in brackets); default port,
  fragment and user-info (possible personal data) removed; empty path -> ``/``; path and query kept verbatim;
  at most 2048 characters.
* Hashes: lowercase hex, type by length (32 md5, 40 sha1, 64 sha256).

Errors are ``InvalidIndicator`` (a ``app.core.canonical.InvalidValue``) and never echo the input.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

import idna

from app.core.canonical import InvalidValue

IOC_TYPES = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256")
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
URL_SCHEMES = {"http": 80, "https": 443, "ftp": 21}
MAX_URL_LENGTH = 2048
MAX_INPUT_LENGTH = 8192

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_HEX = re.compile(r"^[0-9a-f]+$")
_FORBIDDEN_URL_CHARS = re.compile(r"[\x00-\x20\x7f\\]")
_TAG = re.compile(r"^[a-z0-9:._-]{1,64}$")
_TAG_DROP = re.compile(r"[^a-z0-9:._-]")

# Defang spellings seen in reports and feeds. Scheme rewrites only apply in a scheme position.
_REFANG_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}", re.IGNORECASE), "."),
    (re.compile(r"(?<![a-z0-9])h(?:xx|XX|xX|Xx)p(s?)(?=:)", re.IGNORECASE), r"http\1"),
    (re.compile(r"(?<![a-z0-9])fxp(?=:)", re.IGNORECASE), "ftp"),
)

_EXTRA_NON_GLOBAL = tuple(
    ipaddress.ip_network(n)
    for n in (
        "100.64.0.0/10",  # carrier-grade NAT
        "192.0.0.0/24",  # IETF protocol assignments
        "192.0.2.0/24",  # documentation (TEST-NET-1/2/3)
        "198.51.100.0/24",
        "203.0.113.0/24",
        "198.18.0.0/15",  # benchmarking
        "240.0.0.0/4",
        "2001:db8::/32",  # documentation
    )
)


class InvalidIndicator(InvalidValue):
    """The observable cannot be canonicalized (malformed, wrong type or not globally routable)."""


@dataclass(frozen=True)
class Canonical:
    type: str
    value: str


# --------------------------------------------------------------------------- refang / defang


def refang(value: str) -> str:
    out = value
    for pattern, replacement in _REFANG_RULES:
        out = pattern.sub(replacement, out)
    return out


def defang(value: str) -> str:
    """Inverse of :func:`refang` for canonical values (used for safe display and property tests)."""
    out = value.replace(".", "[.]")
    return re.sub(r"^(http|ftp)(s?)(?=:)", lambda m: ("hxxp" if m.group(1) == "http" else "fxp") + m.group(2), out)


# --------------------------------------------------------------------------- IP addresses


def is_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_global_ip(ip.ipv4_mapped)
        if ip.is_site_local:
            return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    if any(ip.version == net.version and ip in net for net in _EXTRA_NON_GLOBAL):
        return False
    return ip.is_global


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if "%" in value:  # zone ids are interface-local, never a global indicator
        raise InvalidIndicator("invalid IP address")
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        raise InvalidIndicator("invalid IP address") from None


def canonical_ip(value: str, *, version: int | None = None) -> Canonical:
    ip = _parse_ip(value.strip())
    if version is not None and ip.version != version:
        raise InvalidIndicator(f"expected an IPv{version} address")
    if not is_global_ip(ip):
        raise InvalidIndicator("IP address is not globally routable")
    return Canonical("ipv4" if ip.version == 4 else "ipv6", ip.compressed)


# --------------------------------------------------------------------------- domains


def _a_label(label: str) -> str:
    """IDNA 2008 checks apply to U-labels and ``xn--`` A-labels only.

    Plain ASCII labels pass through unchanged and are validated as LDH labels by the caller. Real hostnames such
    as ``r1---sn-4g5e6nsz.googlevideo.com`` have ``--`` in positions 3-4, which IDNA forbids for IDN labels.
    """
    if label.isascii() and not label.startswith("xn--"):
        return label
    return idna.alabel(label).decode("ascii")


def canonical_domain(value: str) -> str:
    v = unicodedata.normalize("NFKC", value).strip().rstrip(".").lower()
    if not v or len(v) > 253 or any(ch.isspace() for ch in v):
        raise InvalidIndicator("invalid domain name")
    try:
        mapped = idna.uts46_remap(v, std3_rules=True, transitional=False)
        ascii_name = ".".join(_a_label(label) for label in mapped.split("."))
    except (idna.IDNAError, UnicodeError, ValueError):
        raise InvalidIndicator("invalid domain name") from None
    labels = ascii_name.split(".")
    if len(ascii_name) > 253 or len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise InvalidIndicator("invalid domain name")
    if labels[-1].isdigit():
        raise InvalidIndicator("invalid domain name (numeric top-level label)")
    return ascii_name


def parent_domains(domain: str) -> list[str]:
    """``a.b.example.com`` -> itself and every parent, longest first (used for suffix matching)."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


# --------------------------------------------------------------------------- URLs


def _canonical_host(host: str) -> str:
    if ":" in host:  # IPv6 literal (urlsplit strips the brackets)
        return f"[{canonical_ip(host, version=6).value}]"
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return canonical_domain(host)
    return canonical_ip(str(ip), version=4).value


def canonical_url(value: str) -> str:
    v = value.strip()
    if not v or len(v) > MAX_INPUT_LENGTH or _FORBIDDEN_URL_CHARS.search(v):
        raise InvalidIndicator("invalid URL")
    try:
        parts = urlsplit(v)
        port = parts.port
    except ValueError:
        raise InvalidIndicator("invalid URL") from None
    scheme = parts.scheme.lower()
    if scheme not in URL_SCHEMES:
        raise InvalidIndicator("unsupported URL scheme")
    hostname = parts.hostname
    if not hostname:
        raise InvalidIndicator("URL has no host")
    host = _canonical_host(hostname)
    netloc = host if port is None or port == URL_SCHEMES[scheme] else f"{host}:{port}"
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    url = f"{scheme}://{netloc}{path}{query}"
    if len(url) > MAX_URL_LENGTH:
        raise InvalidIndicator("URL is too long")
    return url


def url_host(url: str) -> str:
    """Host of a canonical URL without brackets (domain or IP literal)."""
    host = urlsplit(url).hostname
    if not host:
        raise InvalidIndicator("URL has no host")
    return host


# --------------------------------------------------------------------------- hashes


def detect_hash_type(value: str) -> str:
    v = value.strip().lower()
    hash_type = HASH_LENGTHS.get(len(v))
    if hash_type is None or not _HEX.match(v):
        raise InvalidIndicator("invalid hash")
    return hash_type


def canonical_hash(value: str, hash_type: str) -> str:
    v = value.strip().lower()
    if detect_hash_type(v) != hash_type:
        raise InvalidIndicator(f"value is not a valid {hash_type} hash")
    return v


# --------------------------------------------------------------------------- dispatch


def canonicalize(ioc_type: str, value: str) -> Canonical:
    if not isinstance(value, str) or len(value) > MAX_INPUT_LENGTH:
        raise InvalidIndicator("invalid value")
    raw = refang(value).strip()
    if ioc_type == "ipv4":
        return canonical_ip(raw, version=4)
    if ioc_type == "ipv6":
        return canonical_ip(raw, version=6)
    if ioc_type == "domain":
        return Canonical("domain", canonical_domain(raw))
    if ioc_type == "url":
        return Canonical("url", canonical_url(raw))
    if ioc_type in ("md5", "sha1", "sha256"):
        return Canonical(ioc_type, canonical_hash(raw, ioc_type))
    raise InvalidIndicator("unsupported indicator type")


def canonical_ip_any(value: str) -> Canonical:
    """IP of either family (for sources that do not say which), e.g. MISP ``ip-dst``."""
    return canonical_ip(refang(value).strip())


def canonical_allowlist_value(entry_type: str, value: str) -> str:
    """Allowlist entries use the same canonical forms as IOCs, plus ``cidr``, ``domain_suffix``, ``url_prefix``."""
    raw = refang(value).strip()
    if entry_type == "cidr":
        try:
            return ipaddress.ip_network(raw, strict=False).with_prefixlen
        except ValueError:
            raise InvalidIndicator("invalid CIDR range") from None
    if entry_type == "domain_suffix":
        return canonical_domain(raw)
    if entry_type == "url_prefix":
        return canonical_url(raw)
    if entry_type in IOC_TYPES:
        return canonicalize(entry_type, raw).value
    raise InvalidIndicator("unsupported allowlist type")


# --------------------------------------------------------------------------- tags


def normalize_tag(value: str) -> str | None:
    """Feed tags -> ``[a-z0-9:._-]{1,64}`` (whitespace becomes ``-``); ``None`` when nothing usable remains."""
    v = "-".join(unicodedata.normalize("NFKC", value).strip().lower().split())
    v = _TAG_DROP.sub("", v)[:64]
    return v if v and _TAG.match(v) else None


def is_valid_tag(value: str) -> bool:
    return bool(_TAG.match(value))
