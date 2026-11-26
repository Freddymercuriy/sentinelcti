"""CPE 2.3 formatted-string parsing and version comparison for CVE-to-asset matching.

* ``parse_cpe23`` splits on unescaped colons and unescapes ``\\x`` quoting (``solidfire_\\&_hci`` ...).
* ``compare_versions`` uses PEP 440 (``packaging.version``) when both sides parse, otherwise a natural-order
  fallback that understands vendor suffixes such as PAN-OS hotfixes (``10.2.9-h1``) or OpenSSL letters.
* ``version_matches`` applies NVD ``cpeMatch`` semantics: version ranges, exact versions, ``*`` and ``-``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app.core.canonical import InvalidValue, canonical_cpe_token

try:  # packaging ships with kombu/celery; keep the fallback comparator usable without it
    from packaging.version import InvalidVersion, Version
except ImportError:  # pragma: no cover
    Version = None  # type: ignore[assignment,misc]
    InvalidVersion = ValueError  # type: ignore[assignment,misc]

PARTS = frozenset({"a", "o", "h"})
ANY, NA = "*", "-"
RANGE_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
_PRE_RELEASE = frozenset({"alpha", "a", "beta", "b", "rc", "cr", "pre", "preview", "dev", "snapshot", "milestone", "m"})
_TOKEN = re.compile(r"\d+|[a-z]+")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_LEADING_V = re.compile(r"^v(?=\d)")


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str
    update: str
    edition: str
    language: str
    sw_edition: str
    target_sw: str
    target_hw: str
    other: str


def _split(value: str) -> list[str] | None:
    """Split on unescaped ``:`` and drop the ``\\`` quoting; ``None`` for a dangling escape."""
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for ch in value:
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(ch)
    if escaped:
        return None
    fields.append("".join(current))
    return fields


def parse_cpe23(value: Any) -> Cpe | None:
    if not isinstance(value, str) or not value.startswith("cpe:2.3:"):
        return None
    fields = _split(value)
    if fields is None or len(fields) != 13 or any(f == "" for f in fields):
        return None
    if fields[2] not in PARTS:
        return None
    return Cpe(*fields[2:])


def match_key(value: str | None) -> str | None:
    """Comparison key for vendor/product names: canonical CPE token without separators (``pan-os`` -> ``panos``)."""
    if not value:
        return None
    try:
        token = canonical_cpe_token(value)
    except InvalidValue:
        return None
    return _NON_ALNUM.sub("", token) or None


def _pep440(value: str) -> Any:
    if Version is None:  # pragma: no cover
        return None
    try:
        return Version(value)
    except InvalidVersion:
        return None


def _natural_key(value: str) -> list[tuple[int, int, str]]:
    """Pre-release words < end of version < other suffix letters (hotfix ``h1``, OpenSSL ``k``) < numbers."""
    key: list[tuple[int, int, str]] = []
    for token in _TOKEN.findall(_LEADING_V.sub("", value.strip().lower())):
        if token.isdigit():
            key.append((3, int(token), ""))
        elif token in _PRE_RELEASE:
            key.append((0, 0, token))
        else:
            key.append((2, 0, token))
    key.append((1, 0, ""))
    return key


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1 like ``cmp(a, b)``."""
    pa, pb = _pep440(a.strip()), _pep440(b.strip())
    if pa is not None and pb is not None:
        return (pa > pb) - (pa < pb)
    ka, kb = _natural_key(a), _natural_key(b)
    return (ka > kb) - (ka < kb)


def version_matches(entry: dict[str, Any], version: str) -> bool:
    """Is ``version`` affected by one NVD ``cpeMatch`` entry?"""
    cpe = parse_cpe23(entry.get("criteria"))
    if cpe is None:
        return False
    start_incl, start_excl, end_incl, end_excl = (entry.get(k) for k in RANGE_KEYS)
    if start_incl or start_excl or end_incl or end_excl:
        if start_incl and compare_versions(version, start_incl) < 0:
            return False
        if start_excl and compare_versions(version, start_excl) <= 0:
            return False
        if end_incl and compare_versions(version, end_incl) > 0:
            return False
        return not (end_excl and compare_versions(version, end_excl) >= 0)
    if cpe.version in (ANY, NA):  # every version / version not applicable
        return True
    return compare_versions(version, cpe.version) == 0


def software_version(version: str | None, cpe23: str | None) -> str | None:
    """Concrete version of an inventory entry, or ``None`` when unknown (``*``/``-``/empty)."""
    explicit = (version or "").strip()
    if explicit and explicit not in (ANY, NA):
        return explicit
    cpe = parse_cpe23(cpe23) if cpe23 else None
    if cpe is not None and cpe.version not in (ANY, NA):
        return cpe.version
    return None


def range_text(entry: dict[str, Any]) -> str:
    """Human-readable range, e.g. ``>=5.0 <5.4.260``; empty when the entry has no range."""
    ops = (">=", ">", "<=", "<")
    return " ".join(f"{op}{entry[k]}" for op, k in zip(ops, RANGE_KEYS, strict=True) if entry.get(k))
