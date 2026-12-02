"""CVE ids, defanged IOCs and plain mentions from the stored (masked) title and snippet.

* **CVEs**: only ids written verbatim (``CVE-YYYY-NNNN+``), upper-cased, deduplicated, at most ``MAX_CVES``.
* **IOCs**: only *defanged* indicators count: a token that contains ``hxxp``/``fxp`` in a scheme position, ``[.]``,
  ``(.)``, ``{.}``, ``[dot]`` or ``[:]``. It is refanged (``app.intel.canonical.refang``) and canonicalized as a
  URL, IPv4/IPv6 address or domain; anything invalid or not globally routable is dropped. Reports defang what they
  consider malicious, so this keeps the victims' own domains (written plainly in news) out of the indicator store.
  A deliberate tightening of plan B.7.
* **Mentions**: plain (not defanged) domains, URL hosts and public IPv4 addresses. They help clustering and asset
  matching and are shown on the incident, but they are never indicators.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.core.canonical import InvalidValue
from app.intel.canonical import canonical_domain, canonical_ip, canonical_url, refang

MAX_CVES = 20
MAX_IOCS = 50
MAX_MENTIONS = 30

_CVE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
_DEFANG_MARK = re.compile(
    r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}|\[:\]|\[://\]|(?<![a-z0-9])(?:hxxps?|fxp)(?=[:\[])", re.IGNORECASE
)
_TOKEN = re.compile(r"\S+")
_TRAILING = ".,;:!?\"'»«“”)>]}"
_LEADING = "\"'«“(<[{"
_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"']+", re.IGNORECASE)
_HOST = re.compile(
    r"(?<![\w.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23})(?![\w-])", re.IGNORECASE
)
_PLAIN_IPV4 = re.compile(r"(?<![\d.\[])(?:\d{1,3}\.){3}\d{1,3}(?![\d.\]])")
NOT_TLDS = frozenset(
    {
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "rar", "7z", "exe", "dll", "js", "php", "html",
        "htm", "png", "jpg", "jpeg", "gif", "txt", "csv", "json", "xml", "apk", "bin", "sh", "py", "msi", "iso",
    }
)  # fmt: skip


@dataclass
class Extracted:
    cves: list[str] = field(default_factory=list)
    iocs: list[dict[str, str]] = field(default_factory=list)  # {"type", "value"} canonical, refanged
    mentions: list[str] = field(default_factory=list)


def extract_cves(text: str) -> list[str]:
    out: list[str] = []
    for m in _CVE.finditer(text):
        cve = f"CVE-{m.group(1)}-{m.group(2)}"
        if cve not in out:
            out.append(cve)
    return out[:MAX_CVES]


def _strip(token: str) -> str:
    while token and token[-1] in _TRAILING and not token.endswith(("[.]", "(.)", "{.}", "[:]", "[dot]")):
        token = token[:-1]
    while token and token[0] in _LEADING and not token.startswith(("[.]", "(.)", "{.}")):
        token = token[1:]
    return token


def _classify(value: str) -> dict[str, str] | None:
    try:
        if re.match(r"^(?:https?|ftp)://", value, re.IGNORECASE):
            return {"type": "url", "value": canonical_url(value)}
        if _IPV4.match(value):
            return {"type": "ipv4", "value": canonical_ip(value, version=4).value}
        if ":" in value and re.fullmatch(r"[0-9a-fA-F:]+", value):
            return {"type": "ipv6", "value": canonical_ip(value, version=6).value}
        if "." in value and not value.rsplit(".", 1)[-1].isdigit():
            domain = canonical_domain(value)
            if domain.rsplit(".", 1)[-1] in NOT_TLDS:
                return None
            return {"type": "domain", "value": domain}
    except (InvalidValue, ValueError):
        return None
    return None


def extract_iocs(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for m in _TOKEN.finditer(text):
        token = _strip(m.group(0))
        if not token or not _DEFANG_MARK.search(token):
            continue
        ioc = _classify(refang(token))
        if ioc is not None and ioc not in out:
            out.append(ioc)
        if len(out) >= MAX_IOCS:
            break
    return out


def extract_mentions(text: str, *, exclude: set[str] = frozenset()) -> list[str]:  # type: ignore[assignment]
    """Plain hosts and public IPv4 addresses; defanged tokens are skipped (they are IOCs)."""
    plain = " ".join(t for t in _TOKEN.findall(text) if not _DEFANG_MARK.search(t))
    out: list[str] = []

    def add(value: str) -> None:
        if value and value not in exclude and value not in out:
            out.append(value)

    for url in _URL.findall(plain):
        try:
            host = canonical_url(_strip(url)).split("/")[2].split(":")[0]
        except (InvalidValue, ValueError, IndexError):
            continue
        add(host)
    for m in _HOST.finditer(plain):
        candidate = m.group(1).lower()
        if candidate.rsplit(".", 1)[-1] in NOT_TLDS:
            continue
        try:
            add(canonical_domain(candidate))
        except (InvalidValue, ValueError):
            continue
    for m in _PLAIN_IPV4.finditer(plain):
        try:
            add(canonical_ip(m.group(0), version=4).value)
        except (InvalidValue, ValueError):
            continue
    return out[:MAX_MENTIONS]


def extract(text: str) -> Extracted:
    iocs = extract_iocs(text)
    return Extracted(
        cves=extract_cves(text),
        iocs=iocs,
        mentions=extract_mentions(text, exclude={i["value"] for i in iocs}),
    )
