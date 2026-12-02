"""Render incidents as Telegram channel posts (Bot API HTML parse mode).

Rules:
* Only ``<b>``, ``<i>`` and ``<a href>`` are emitted (a subset of the tags the Bot API supports); every piece of
  text is HTML-escaped with the entities Telegram accepts (``&lt; &gt; &amp; &quot;``).
* URLs, domains and IPv4 addresses in the body are defanged (``hxxp``, ``[.]``) so nothing in the text is a link.
* The only link is the source URL stored in the DB (``safe_source_url``): http(s), no credentials, never an onion
  host, never a download (archive/executable) URL.
* The 4096-character limit is measured on the text *after* entity parsing, in UTF-16 code units (conservative),
  and the summary is cut to fit; ``…`` marks a cut. ``link_preview_options.is_disabled`` is set by the channel.
* Text: severity emoji and label, category, countries, the claim label when ``is_claim``, an "unverified" label for
  ``auto_labeled``, ``summary_uz`` (validated LLM, template or analyst text), the victim as "sector + country"
  unless naming is allowed (``policy.victim_may_be_named``), confidence, source counts and hashtags
  (``#UZ #ransomware``). The incident title is never posted: it is the masked source headline and may name a victim.

Uzbek wording marked ``# review`` should be checked by a native speaker.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.outputs.channels.telegram import (
    MAX_TEXT,
    SEVERITY_EMOJI,
    clip,
    escape_html,
    text_length,
    visible_length,
    visible_text,
)
from app.regional.pipeline.summary import CATEGORY_UZ, COUNTRY_UZ, SEVERITY_UZ, template_summary

SECTOR_UZ = {  # review
    "government": "davlat sektori",
    "banking": "bank va moliya",
    "payments": "to'lov tizimlari",
    "telecom": "telekommunikatsiya",
    "energy": "energetika",
    "healthcare": "sog'liqni saqlash",
    "education": "ta'lim",
    "transport": "transport",
    "manufacturing": "ishlab chiqarish",
    "retail": "savdo",
    "it": "IT",
    "media": "OAV",
    "other": "boshqa",
}
LABEL_CLAIM = "⚠️ <b>Da'vo:</b> hujumchilarning tasdiqlanmagan da'vosi"  # review
LABEL_UNVERIFIED = "❕ <i>Avtomatik e'lon: ma'lumot hali to'liq tasdiqlanmagan</i>"  # review
LABEL_UPDATE = "🔄 <b>Yangilanish</b>"  # review
DOWNLOAD_EXTENSIONS = (
    ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".exe", ".msi", ".dll", ".scr", ".bat", ".cmd",
    ".ps1", ".vbs", ".jar", ".apk", ".ipa", ".dmg", ".iso", ".img", ".bin", ".elf", ".sh", ".lnk", ".hta",
)  # fmt: skip
MAX_URL = 2048
MAX_VICTIM = 200
MAX_LIST = 8
DIGEST_ENTRY_SUMMARY = 220

_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"']+")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}\b")
_HASHTAG_SAFE = re.compile(r"[^A-Za-z0-9_]")


def _defang_url(url: str) -> str:
    scheme, _, rest = url.partition("://")
    scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}.get(scheme.lower(), scheme)
    return f"{scheme}://{rest.replace('.', '[.]')}"


def defang_text(text: str) -> str:
    """Defang URLs, IPv4 addresses and domain names in free text (idempotent on already-defanged text)."""
    text = _URL.sub(lambda m: _defang_url(m.group(0)), text)
    text = _IPV4.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    return _DOMAIN.sub(lambda m: m.group(0).replace(".", "[.]"), text)


def safe_source_url(url: str | None) -> str | None:
    """``url`` if it may be the post's link, else ``None`` (onion, download, credentials, other schemes)."""
    if not url or len(url) > MAX_URL or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        return None
    if host.endswith(".onion") or host == "onion":
        return None
    if parts.path.lower().rstrip("/").endswith(DOWNLOAD_EXTENSIONS):
        return None
    return url


def hashtag(value: str) -> str | None:
    tag = _HASHTAG_SAFE.sub("_", value).strip("_")
    return f"#{tag[:40]}" if tag else None


@dataclass(frozen=True)
class PostView:
    """Everything a post shows. Built by ``sender`` from the incident and its sources; text fields are masked."""

    severity: str
    category: str
    countries: Sequence[str]
    sectors: Sequence[str]
    is_claim: bool
    confidence: float  # 0..1
    source_count: int
    independent_source_count: int
    summary_uz: str | None
    decision: str
    global_critical: bool = False
    cves: Sequence[str] = ()
    victim: str | None = None  # only when naming is allowed
    source_url: str | None = None  # already passed through safe_source_url
    update: bool = False
    extra: dict[str, str] = field(default_factory=dict)


def _countries(countries: Sequence[str]) -> str:
    return ", ".join(COUNTRY_UZ.get(c, c) for c in countries[:MAX_LIST] if c)


def _sectors(sectors: Sequence[str]) -> str:
    return ", ".join(SECTOR_UZ.get(s, s.replace("_", " ")) for s in sectors[:MAX_LIST] if s)


def _hashtags(view: PostView) -> str:
    tags = [hashtag(c) for c in view.countries[:MAX_LIST]]
    tags.append(hashtag(view.category))
    if view.global_critical:
        tags.append("#KEV")
    seen: list[str] = []
    for tag in tags:
        if tag and tag not in seen:
            seen.append(tag)
    return " ".join(seen)


def summary_text(view: PostView) -> str:
    if view.summary_uz and view.summary_uz.strip():
        return view.summary_uz
    return template_summary(
        category=view.category,
        severity=view.severity,
        countries=list(view.countries),
        cves=list(view.cves),
        is_claim=view.is_claim,
        sources=view.source_count,
        global_critical=view.global_critical,
    )


def _safe(text: str, limit: int) -> str:
    """Plain text -> one-line, defanged, clipped, escaped."""
    return escape_html(clip(defang_text(" ".join(text.split())), limit))


def render_post(view: PostView) -> str:
    """The post as Bot API HTML, at most ``MAX_TEXT`` characters after entity parsing."""
    emoji = SEVERITY_EMOJI.get(view.severity, "⚪")
    severity = SEVERITY_UZ.get(view.severity, view.severity).capitalize()
    category = CATEGORY_UZ.get(view.category, CATEGORY_UZ["other"])
    head: list[str] = []
    if view.update:
        head.append(LABEL_UPDATE)
    head.append(f"{emoji} <b>{_safe(f'{severity}: {category}', 200)}</b>")
    where = _countries(view.countries)
    if where:
        head.append(f"🌍 {_safe(where, 200)}")
    if view.is_claim:
        head.append(LABEL_CLAIM)
    if view.decision == "auto_labeled":
        head.append(LABEL_UNVERIFIED)

    facts: list[str] = []
    if view.victim:
        facts.append(f"<b>Tashkilot:</b> {_safe(view.victim, MAX_VICTIM)}")  # review
    else:
        sector = _sectors(view.sectors) or "aniqlanmagan"  # review
        facts.append(f"<b>Soha:</b> {_safe(sector, 300)}; <b>Davlat:</b> {_safe(where or 'mintaqa', 200)}")  # review
    if view.cves:
        facts.append(f"<b>CVE:</b> {_safe(', '.join(view.cves[:MAX_LIST]), 200)}")
    confidence = max(0, min(100, round(view.confidence * 100)))
    facts.append(
        f"<b>Ishonchlilik:</b> {confidence}% · <b>Manbalar:</b> {view.source_count} "  # review
        f"(mustaqil: {view.independent_source_count})"
    )
    tail: list[str] = []
    if view.source_url:
        tail.append(f'<a href="{escape_html(view.source_url)}">Manba</a>')  # review
    tags = _hashtags(view)
    if tags:
        tail.append(escape_html(tags))

    def assemble(summary_html: str) -> str:
        blocks = ["\n".join(head)]
        if summary_html:
            blocks.append(summary_html)
        blocks.append("\n".join(facts))
        if tail:
            blocks.append("\n".join(tail))
        return "\n\n".join(blocks)

    room = MAX_TEXT - visible_length(assemble(""))
    summary = defang_text(summary_text(view).strip())
    out = assemble(escape_html(clip(summary, max(0, room - 2))))
    while visible_length(out) > MAX_TEXT:  # pragma: no cover - defensive; fixed parts are bounded far below 4096
        room -= 64
        out = assemble(escape_html(clip(summary, max(0, room))))
    return out


@dataclass(frozen=True)
class DigestEntry:
    severity: str
    category: str
    countries: Sequence[str]
    summary_uz: str | None
    is_claim: bool
    source_url: str | None = None
    unverified: bool = False  # decision auto_labeled: the same label as a post, in short
    confidence: float | None = None


def render_digest(day: dt.date, entries: Sequence[DigestEntry]) -> str:
    """Daily digest: one line per incident, as many as fit in ``MAX_TEXT``; the rest are counted."""
    head = f"🗞 <b>Kunlik dayjest — {day.isoformat()}</b>\n{len(entries)} ta hodisa"  # review
    footer = "#dayjest"
    lines: list[str] = []
    for index, entry in enumerate(entries, start=1):
        emoji = SEVERITY_EMOJI.get(entry.severity, "⚪")
        category = CATEGORY_UZ.get(entry.category, CATEGORY_UZ["other"])
        where = _countries(entry.countries) or "mintaqa"
        summary = entry.summary_uz or ""
        line = f"{index}. {emoji} <b>{_safe(category, 120)}</b> · {_safe(where, 120)}"
        if entry.is_claim:
            line += " · <i>da'vo</i>"  # review
        if entry.unverified:
            line += " · <i>tasdiqlanmagan</i>"  # review
        if entry.confidence is not None:
            line += f" · {max(0, min(100, round(entry.confidence * 100)))}%"
        if summary.strip():
            line += f"\n{_safe(summary, DIGEST_ENTRY_SUMMARY)}"
        if entry.source_url:
            line += f' <a href="{escape_html(entry.source_url)}">Manba</a>'
        remaining = len(entries) - index
        more = f"\n… va yana {remaining} ta" if remaining else ""  # review
        candidate = "\n\n".join([head, *lines, line + more, footer])
        if visible_length(candidate) > MAX_TEXT:
            rest = len(entries) - len(lines)
            lines.append(f"… va yana {rest} ta")  # review
            break
        lines.append(line)
    return "\n\n".join([head, *lines, footer])


__all__ = [
    "DigestEntry",
    "PostView",
    "defang_text",
    "render_digest",
    "render_post",
    "safe_source_url",
    "text_length",
    "visible_text",
]
