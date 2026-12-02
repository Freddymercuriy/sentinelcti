"""The fixed sector vocabulary of Module 8 (incidents, items, the LLM output schema) and mappings onto it."""

from __future__ import annotations

import re

SECTORS = (
    "government",
    "banking",
    "payments",
    "telecom",
    "energy",
    "healthcare",
    "education",
    "transport",
    "manufacturing",
    "retail",
    "it",
    "media",
    "other",
)
CRITICAL_SECTORS = frozenset({"government", "banking", "payments", "telecom", "energy", "healthcare"})

# ransomware.live ``activity`` values and free-form sector words -> the vocabulary (lowercase substring tests)
_RULES: tuple[tuple[str, str], ...] = (
    ("government", "government"),
    ("public sector", "government"),
    ("defense", "government"),
    ("financ", "banking"),
    ("bank", "banking"),
    ("insurance", "banking"),
    ("payment", "payments"),
    ("telecom", "telecom"),
    ("energy", "energy"),
    ("oil", "energy"),
    ("utilit", "energy"),
    ("health", "healthcare"),
    ("pharma", "healthcare"),
    ("education", "education"),
    ("transport", "transport"),
    ("logistic", "transport"),
    ("manufactur", "manufacturing"),
    ("industr", "manufacturing"),
    ("construction", "manufacturing"),
    ("retail", "retail"),
    ("consumer", "retail"),
    ("hospitality", "retail"),
    ("technology", "it"),
    ("software", "it"),
    ("media", "media"),
    ("communication", "media"),
)
_WORD = re.compile(r"[^a-z ]+")


def map_sector(value: str | None) -> str | None:
    """The vocabulary entry for a sector name, ``other`` for an unknown non-empty name, ``None`` for nothing."""
    if not value:
        return None
    text = _WORD.sub(" ", value.lower()).strip()
    if not text:
        return None
    if text in SECTORS:
        return text
    for needle, sector in _RULES:
        if needle in text:
            return sector
    return "other"
