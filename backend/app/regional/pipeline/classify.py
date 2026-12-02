"""Deterministic classification (always runs) and the merge with a post-validated LLM result.

Rules (``classifier='rules'``):

* **category**: the summed weights of the matched ``keyword`` dictionary terms per category (seeded in seven
  languages); the best category needs ``CATEGORY_MIN_WEIGHT`` (15), else ``other``. A claim that names an actor
  (ransomware.live) adds ``CLAIM_RANSOMWARE_WEIGHT`` to ``ransomware``. Ties follow ``ITEM_CATEGORIES`` order.
* **severity**: ``BASE_SEVERITY`` of the category; one level up when a critical sector is affected (government,
  banking, payments, telecom, energy, healthcare); at least ``high`` when a CVE of the item is in CISA KEV; one
  level down (not below ``low``) for an unconfirmed claim; ``critical`` for global-critical incidents.
* **sectors**: the item's structured sector, plus the sectors of matched organization terms.

LLM merge (``classifier='llm:<model>'``): category (when the model says something other than ``other``),
severity, sectors, claim flag (OR with the rules), confidence and the validated Uzbek summary; the KEV and
global-critical floors still apply. Countries are the union of the deterministic and the validated LLM countries.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from app.models.alerting import SEVERITIES
from app.models.regional import ITEM_CATEGORIES
from app.regional.dictionary import Match, Matcher
from app.regional.llm.validate import Validated
from app.regional.sectors import CRITICAL_SECTORS, map_sector

CATEGORY_MIN_WEIGHT = 15
CLAIM_RANSOMWARE_WEIGHT = 30
BASE_SEVERITY = {
    "ransomware": "high",
    "apt_espionage": "high",
    "data_leak": "medium",
    "phishing_fraud": "medium",
    "ddos_hacktivism": "medium",
    "malware_campaign": "medium",
    "vulnerability": "medium",
    "access_sale": "medium",
    "defacement": "low",
    "other": "low",
}


@dataclass
class Classification:
    category: str
    severity: str
    sectors: list[str]
    is_claim: bool
    confidence: int | None = None
    summary_uz: str | None = None
    classifier: str = "rules"


def _shift(severity: str, steps: int, *, floor: str = "info") -> str:
    index = min(len(SEVERITIES) - 1, max(SEVERITIES.index(floor), SEVERITIES.index(severity) + steps))
    return SEVERITIES[index]


def at_least(severity: str, floor: str) -> str:
    return severity if SEVERITIES.index(severity) >= SEVERITIES.index(floor) else floor


def max_severity(values: Sequence[str]) -> str:
    return max(values, key=SEVERITIES.index) if values else "low"


def rules_category(matches: Sequence[Match], *, is_claim: bool, actors: Sequence[str]) -> str:
    weights = Matcher.categories(matches)
    if is_claim and actors:
        weights["ransomware"] = weights.get("ransomware", 0) + CLAIM_RANSOMWARE_WEIGHT
    best = max(
        (c for c in ITEM_CATEGORIES if weights.get(c, 0) >= CATEGORY_MIN_WEIGHT),
        key=lambda c: (weights[c], -ITEM_CATEGORIES.index(c)),
        default="other",
    )
    return best


def rules_sectors(matches: Sequence[Match], structured: Sequence[str]) -> list[str]:
    out: list[str] = []
    for value in [*structured, *(m.sector for m in matches if m.kind == "org" and m.sector)]:
        sector = map_sector(value)
        if sector and sector not in out:
            out.append(sector)
    return out


def apply_floors(severity: str, *, kev: bool, global_critical: bool) -> str:
    if global_critical:
        return "critical"
    return at_least(severity, "high") if kev else severity


def rules_severity(category: str, sectors: Sequence[str], *, is_claim: bool, kev: bool) -> str:
    severity = BASE_SEVERITY.get(category, "low")
    if CRITICAL_SECTORS & set(sectors):
        severity = _shift(severity, 1)
    if is_claim:
        severity = _shift(severity, -1, floor="low")
    return apply_floors(severity, kev=kev, global_critical=False)


def classify_rules(
    matches: Sequence[Match], *, structured_sectors: Sequence[str], actors: Sequence[str], is_claim: bool, kev: bool
) -> Classification:
    category = rules_category(matches, is_claim=is_claim, actors=actors)
    sectors = rules_sectors(matches, structured_sectors)
    return Classification(
        category=category,
        severity=rules_severity(category, sectors, is_claim=is_claim, kev=kev),
        sectors=sectors,
        is_claim=is_claim,
    )


def merge_llm(rules: Classification, llm: Validated, *, model: str, kev: bool) -> Classification:
    sectors = list(dict.fromkeys([*rules.sectors, *llm.sectors]))
    return Classification(
        category=llm.category if llm.category != "other" else rules.category,
        severity=apply_floors(llm.severity, kev=kev, global_critical=False),
        sectors=sectors,
        is_claim=rules.is_claim or llm.is_claim,
        confidence=llm.confidence,
        summary_uz=llm.summary_uz,
        classifier=f"llm:{model}"[:64],
    )
