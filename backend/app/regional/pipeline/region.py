"""The deterministic region score of an item (0-100) and its decision against the settings thresholds.

Inputs, per country (``*`` = region-wide, e.g. actor terms; it adds to every country):

* the stage-1 dictionary matcher over the stored title, snippet, masked claimed victim (stage 6: claim sources keep
  the victim out of title and snippet) and the extracted IOC values and mentions
  (country names, cities, ``.uz``/``.kz``/``.kg``/``.tj``/``.tm`` hosts and TLDs, organizations, actors,
  campaigns; ``keyword`` terms never count);
* the item URL's TLD: ``URL_TLD_WEIGHT`` (15) for that country. National media publish everything under their TLD,
  so the URL alone stays below the default borderline score;
* a country set by a structured source (ransomware.live queries by country): ``STRUCTURED_COUNTRY_WEIGHT`` (100);
* source bonuses: ``cert``/``regulator`` sources whose ``country_focus`` includes one of the five countries add
  ``CERT_FOCUS_BONUS`` (30) to each focus country; ``vendor_research`` sources add ``VENDOR_RESEARCH_BONUS`` (10)
  to every country that already has evidence of its own (never from nothing).

IP->country stays off (stage-1 flag). The item score is the best country total, capped at 100. Decision:
``>= region_min_score`` relevant; ``< region_borderline_score`` irrelevant (the item is deleted and tombstoned);
in between borderline (the LLM decides when allowed, otherwise ``needs_review``). The countries of an item are the
ones whose own evidence reaches ``COUNTRY_MIN_EVIDENCE`` (15), so an ambiguous word alone (weight 5-15) never
names a country.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from app.models.regional import COUNTRIES
from app.regional.dictionary import MAX_SCORE, REGION_WIDE, Match, Matcher
from app.regional.fetch import host_of

URL_TLD_WEIGHT = 15
STRUCTURED_COUNTRY_WEIGHT = MAX_SCORE
CERT_FOCUS_BONUS = 30
VENDOR_RESEARCH_BONUS = 10
COUNTRY_MIN_EVIDENCE = 15
FOCUS_SOURCE_TYPES = frozenset({"cert", "regulator"})
MAX_HIT_TERMS = 20

Decision = Literal["relevant", "borderline", "irrelevant"]


@dataclass
class RegionResult:
    score: int
    decision: Decision
    countries: list[str]
    matches: list[Match] = field(default_factory=list)
    scores: dict[str, int] = field(default_factory=dict)
    bonuses: dict[str, int] = field(default_factory=dict)

    def hits(self) -> dict[str, Any]:
        """The ``regional_items.region_hits`` document (term values are dictionary entries, not item text)."""
        terms = []
        for m in self.matches:
            entry = {"kind": m.kind, "value": m.value, "country": m.country}
            if entry not in terms:
                terms.append(entry)
        return {
            "score": self.score,
            "decision": self.decision,
            "scores": self.scores,
            "bonuses": self.bonuses,
            "terms": terms[:MAX_HIT_TERMS],
        }


def thresholds_of(thresholds: dict[str, Any]) -> tuple[int, int]:
    minimum = int(thresholds.get("region_min_score") or 40)
    borderline = int(thresholds.get("region_borderline_score") or max(1, minimum // 2))
    return minimum, min(borderline, minimum)


def score_region(
    matcher: Matcher,
    *,
    texts: Iterable[str],
    url: str | None,
    source_type: str | None,
    country_focus: Sequence[str],
    structured_countries: Sequence[str],
    thresholds: dict[str, Any],
) -> RegionResult:
    matches = matcher.match("\n".join(t for t in texts if t))
    own: dict[str, int] = dict(Matcher.score(matches))
    bonuses: dict[str, int] = {}

    def add(country: str, weight: int, bucket: dict[str, int]) -> None:
        bucket[country] = bucket.get(country, 0) + weight

    tld = host_of(url).rsplit(".", 1)[-1] if url else ""
    for term in matcher.tlds.get(tld, ()) if tld else ():
        if term.country:
            add(term.country, URL_TLD_WEIGHT, own)
    for country in structured_countries:
        if country in COUNTRIES:
            add(country, STRUCTURED_COUNTRY_WEIGHT, own)
    if source_type in FOCUS_SOURCE_TYPES:
        for country in country_focus:
            if country in COUNTRIES:
                add(country, CERT_FOCUS_BONUS, bonuses)
    if source_type == "vendor_research":
        for country, value in own.items():
            if value > 0:
                add(country, VENDOR_RESEARCH_BONUS, bonuses)
    wide = own.get(REGION_WIDE, 0) + bonuses.get(REGION_WIDE, 0)
    totals = {
        c: min(MAX_SCORE, own.get(c, 0) + bonuses.get(c, 0) + wide) for c in set(own) | set(bonuses) if c != REGION_WIDE
    }
    score = max(totals.values(), default=min(MAX_SCORE, wide))
    countries = sorted(
        (c for c in totals if own.get(c, 0) + bonuses.get(c, 0) >= COUNTRY_MIN_EVIDENCE),
        key=lambda c: (-totals[c], c),
    )
    minimum, borderline = thresholds_of(thresholds)
    decision: Decision = "relevant" if score >= minimum else "irrelevant" if score < borderline else "borderline"
    return RegionResult(
        score=score,
        decision=decision,
        countries=countries,
        matches=matches,
        scores={k: min(MAX_SCORE, v) for k, v in sorted(own.items())},
        bonuses=dict(sorted(bonuses.items())),
    )
