"""Post-validation of every model answer against its own input (the model is never trusted).

* ``countries`` keeps only codes detected by keyword matching or named in the input (dictionary ``country``,
  ``city`` and ``tld`` terms of weight 15 or more);
* ``summary_uz`` is rejected (``None``) when it is empty or outside 20-600 characters, mostly Cyrillic, names a
  country (dictionary ``country`` terms) other than those allowed above, or carries a CVE id, IPv4 address or domain
  that is not in the input. The answer schema has no CVE/IOC fields, so the summary is where invented indicators would
  appear; extracted CVEs and IOCs always come from the deterministic extractor.
* duplicate countries and sectors are dropped.

Every rejection is counted under a reason code (``reasons``); the summary text is never logged.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from app.intel.canonical import refang
from app.regional.dictionary import Matcher
from app.regional.llm.base import MAX_SUMMARY_CHARS, ClassifyInput, ClassifyOutput

MIN_SUMMARY_CHARS = 20
CYRILLIC_SHARE_LIMIT = 0.5
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_DOMAIN = re.compile(r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.IGNORECASE)
_LETTER = re.compile(r"[^\W\d_]")
_CYRILLIC = re.compile(r"[Ѐ-ӿ]")


@dataclass
class Validated:
    relevant: bool
    countries: list[str]
    category: str
    severity: str
    is_claim: bool
    confidence: int
    sectors: list[str]
    summary_uz: str | None
    reasons: Counter[str] = field(default_factory=Counter)


EVIDENCE_KINDS = frozenset({"country", "city", "tld"})
MIN_EVIDENCE_WEIGHT = 15  # ambiguous words (Mary, Osh, Qarshi: 5-10) never vouch for a country


def _named_countries(matcher: Matcher, text: str) -> set[str]:
    """Countries named in ``text`` by a dictionary country term (the summary check)."""
    return {m.country for m in matcher.match(text) if m.kind == "country" and m.country}


def _input_countries(matcher: Matcher, text: str) -> set[str]:
    """Countries the input names or clearly points at (country, city and TLD terms of real weight)."""
    return {
        m.country
        for m in matcher.match(text)
        if m.kind in EVIDENCE_KINDS and m.country and m.weight >= MIN_EVIDENCE_WEIGHT
    }


def _cyrillic_share(text: str) -> float:
    letters = _LETTER.findall(text)
    if not letters:
        return 0.0
    return sum(1 for ch in letters if _CYRILLIC.match(ch)) / len(letters)


def summary_problem(summary: str, input_text: str, allowed: set[str], matcher: Matcher) -> str | None:
    """The first reason to reject ``summary`` (a reason code), or ``None`` when it passes."""
    text = summary.strip()
    if not MIN_SUMMARY_CHARS <= len(text) <= MAX_SUMMARY_CHARS:
        return "summary_length"
    if _cyrillic_share(text) > CYRILLIC_SHARE_LIMIT:
        return "summary_cyrillic"
    if _named_countries(matcher, text) - allowed:
        return "summary_foreign_country"
    source = refang(input_text).lower()
    if any(cve.lower() not in source for cve in _CVE.findall(text)):
        return "summary_unknown_cve"
    if any(ip not in source for ip in _IPV4.findall(text)):
        return "summary_unknown_ip"
    if any(domain.lower() not in source for domain in _DOMAIN.findall(text)):
        return "summary_unknown_domain"
    return None


def post_validate(output: ClassifyOutput, inp: ClassifyInput, matcher: Matcher) -> Validated:
    reasons: Counter[str] = Counter()
    input_text = f"{inp.title}\n{inp.text}"
    allowed = set(inp.countries) | _input_countries(matcher, input_text)
    countries: list[str] = []
    for code in output.countries:
        if code not in allowed:
            reasons["country_dropped"] += 1
        elif code not in countries:
            countries.append(code)
    sectors: list[str] = list(dict.fromkeys(output.sectors))
    summary: str | None = " ".join(output.summary_uz.split())
    problem = summary_problem(summary or "", input_text, allowed, matcher)
    if problem is not None:
        reasons[problem] += 1
        summary = None
    return Validated(
        relevant=output.relevant,
        countries=countries,
        category=output.category,
        severity=output.severity,
        is_claim=output.is_claim,
        confidence=output.confidence,
        sectors=sectors,
        summary_uz=summary,
        reasons=reasons,
    )
