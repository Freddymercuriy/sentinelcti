"""Publication policy: may an incident be posted to the Telegram channel, and how? (pure functions)

Decisions, most to least permissive: ``auto`` (post), ``auto_labeled`` (post with an "unverified" label),
``review`` (only after an analyst approves it in the review queue), ``never``. **The most restrictive value wins**
across all of these:

1. The **matrix** over the incident: best source reliability x attacker claim x independent source families
   (``matrix_decision``; the table is ``MATRIX`` and is covered cell by cell in the tests).
2. For **every** contributing source: its registry ``publication_policy`` and the settings matrix entry for its
   reliability (``regional_settings.publication_policy_by_reliability``).
3. Hard rules:
   * a ``ransomwarelive`` source is ``never`` (locked until the legal answer; its items are internal corroboration
     only), so an incident it contributed to is never published: its title, victim and summary may come from it;
   * a Telegram source (``telegram_web``/``telegram_mtproto``) caps the incident at ``review``: Telegram content is
     published only through the review queue, never automatically;
   * an onion source is ``never``;
   * an incident without any registry source (a global-critical CISA KEV incident) is ``review``;
   * an incident with an attached image whose OCR text showed personal data (an identity document or a list of
     people; stage 5, ``regional_media.contains_personal_data``) is capped at ``review``.

Publishing itself is a separate switch (``regional_settings.publishing.enabled``, default false): the decision is
computed either way so that the review queue works, but nothing is sent while publishing is off.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from app.regional.llm.gate import TELEGRAM_CONNECTORS

DECISIONS = ("auto", "auto_labeled", "review", "never")  # least to most restrictive
_RANK = {d: i for i, d in enumerate(DECISIONS)}
GRADES = ("A", "B", "C", "D", "E", "F")
NEVER_CONNECTORS = frozenset({"ransomwarelive", "onion"})
NO_SOURCE_DECISION = "review"
PERSONAL_MEDIA_DECISION = "review"

# (reliability group, is_claim, corroborated = independent source families >= 2) -> decision
MATRIX: dict[tuple[str, bool, bool], str] = {
    ("AB", False, True): "auto",
    ("AB", False, False): "auto",
    ("CD", False, True): "auto",
    ("CD", False, False): "auto_labeled",
    ("EF", False, True): "auto_labeled",
    ("EF", False, False): "review",
    ("AB", True, True): "auto_labeled",
    ("AB", True, False): "review",
    ("CD", True, True): "auto_labeled",
    ("CD", True, False): "review",
    ("EF", True, True): "review",
    ("EF", True, False): "review",
}


def most_restrictive(decisions: Iterable[str]) -> str:
    """The most restrictive of ``decisions`` (unknown values count as ``never``); ``auto`` for an empty input."""
    worst = "auto"
    for decision in decisions:
        decision = decision if decision in _RANK else "never"
        if _RANK[decision] > _RANK[worst]:
            worst = decision
    return worst


def grade_group(grade: str | None) -> str:
    if grade in ("A", "B"):
        return "AB"
    if grade in ("C", "D"):
        return "CD"
    return "EF"


def best_grade(grades: Iterable[str | None]) -> str:
    known = [g for g in grades if g in GRADES]
    return min(known) if known else "F"


def matrix_decision(best: str | None, is_claim: bool, independent_sources: int) -> str:
    return MATRIX[(grade_group(best), bool(is_claim), independent_sources >= 2)]


@dataclass(frozen=True)
class SourceFacts:
    """What the policy needs to know about one contributing source."""

    key: str
    connector: str
    reliability: str | None
    publication_policy: str | None  # registry policy (None: no registry profile)


def source_decision(source: SourceFacts, by_reliability: Mapping[str, str]) -> str:
    if source.connector in NEVER_CONNECTORS:
        return "never"
    candidates = [source.publication_policy or "review", by_reliability.get(source.reliability or "F", "review")]
    if source.connector in TELEGRAM_CONNECTORS:
        candidates.append("review")
    return most_restrictive(candidates)


def decide(
    sources: Iterable[SourceFacts],
    *,
    is_claim: bool,
    independent_sources: int,
    by_reliability: Mapping[str, str],
    personal_media: bool = False,
) -> str:
    """The incident's publication decision (see the module docstring)."""
    sources = list(sources)
    if not sources:
        return NO_SOURCE_DECISION
    matrix = matrix_decision(best_grade(s.reliability for s in sources), is_claim, independent_sources)
    caps = [PERSONAL_MEDIA_DECISION] if personal_media else []
    return most_restrictive([matrix, *(source_decision(s, by_reliability) for s in sources), *caps])


def victim_may_be_named(*, victim_disclosure: str, grades: Iterable[str | None], independent_families: int) -> bool:
    """An organization is named only when an analyst set ``victim_disclosure = named`` *and* the evidence is strong:
    a reliability A-B source, or at least two independent source families. Otherwise the post says sector + country.
    """
    if victim_disclosure != "named":
        return False
    return any(g in ("A", "B") for g in grades) or independent_families >= 2


def use_stored_summary(summary_source: str | None, *, approved: bool, auto_llm_summary: bool) -> bool:
    """Whether a post may carry the incident's stored ``summary_uz``; otherwise it gets the template summary, rebuilt
    from the structured fields (category, severity, countries, CVEs, claim flag, source count), which names no one.

    * ``analyst``: always (a person wrote or edited it).
    * ``llm``: only after an analyst approved the publication, or with the admin opt-in
      ``regional_settings.publishing.auto_llm_summary`` (default off). An LLM summary of published text may repeat an
      organisation's or a person's name or overstate an attacker's claim, so no unreviewed post carries one by default.
    * ``template``, unknown or none: the template, rebuilt (the stored copy may be stale).
    """
    if summary_source == "analyst":
        return True
    if summary_source == "llm":
        return approved or auto_llm_summary
    return False
