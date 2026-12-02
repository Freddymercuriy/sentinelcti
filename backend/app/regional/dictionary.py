# ruff: noqa: RUF001, RUF002
"""Region dictionary matcher: which of UZ/KZ/KG/TJ/TM (or the region as a whole) a text is about.

``normalize`` folds case (casefold + NFKC), unifies apostrophes (ʻ ʼ ‘ ’ ` ´ -> ``'``), transliterates every
Cyrillic letter used in Russian, Uzbek, Kazakh, Kyrgyz and Tajik to one Latin spelling, drops Latin diacritics
(Turkmen/Kazakh Latin), collapses whitespace and strips punctuation at token edges. Terms and texts go through the same
folding, so a term written in either script matches text in either script: ``Ўзбекистон`` and ``O'zbekiston`` fold to
``o'zbekiston``; ``Узбекистан`` and ``Uzbekistan`` fold to ``uzbekistan`` (the seeds carry both families).

Matching (``Matcher.match``):

* words: a term matches at a word start; terms of 5+ characters also match with up to 6 more word characters, so
  inflections match (``Казахстане``, ``Toshkentda``); shorter terms (``Osh``, ``Mary``) match whole words only;
* domains: org terms that are domain names (``my.gov.uz``, ``click.uz``) and TLD terms (``uz``, ``xn--80ao21a`` for
  ``.қаз``) match host names found in the text, and TLD terms also match bare mentions (``in the .kz zone``); IDN
  labels are compared in punycode;
* each match carries ``span``: the [start, end) offsets in the given text.

``score`` sums the weights of the distinct terms per country, capped at 100; terms without a country (actors and
campaigns are region-wide) score under ``REGION_WIDE`` (``"*"``). ``keyword`` terms (category hints such as
"ransomware" or "фишинг") never count toward the region score: they only feed the rules classifier
(``categories``). Ambiguous words (``Click``, ``Mary``, ``Beeline``)
are seeded with a low weight so that alone they stay under ``thresholds.region_min_score``.

``get_matcher(session)`` caches one compiled matcher per process and rebuilds it when the dictionary's version stamp
(row count + latest ``updated_at``) changes.
"""

from __future__ import annotations

import re
import unicodedata
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import RegionalDictionaryTerm

REGION_WIDE = "*"
MAX_SCORE = 100
STEM_MIN_LENGTH = 5
STEM_MAX_SUFFIX = 6
DOMAIN_KINDS = frozenset({"tld", "org"})

_APOSTROPHES = {c: "'" for c in "ʻʼʹ‘’‚‛`´′'"}  # the look-alikes are the point
_CYRILLIC = {
    # Russian
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "yo", "ж": "j", "з": "z", "и": "i",
    "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t",
    "у": "u", "ф": "f", "х": "x", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "sh", "ъ": "", "ы": "i", "ь": "",
    "э": "e", "ю": "yu", "я": "ya",
    # Uzbek
    "ў": "o'", "қ": "q", "ғ": "g'", "ҳ": "h",
    # Kazakh / Kyrgyz
    "ә": "a", "ң": "n", "ө": "o", "ұ": "u", "ү": "u", "һ": "h", "і": "i",
    # Tajik
    "ӣ": "i", "ӯ": "u", "ҷ": "j",
}  # fmt: skip
_LATIN = {"ş": "sh", "ç": "ch", "ı": "i", "ß": "ss", "ž": "zh"}
_EDGE = re.compile(r"^\W+|\W+$")
_HOST = re.compile(r"(?<![\w.@-])((?:[\w-]{1,63}\.)+[\w-]{2,63})(?![\w-])")
# a bare TLD mention such as "sites in the .kz zone" (not part of a host name)
_BARE_TLD = re.compile(r"(?<![\w.@/-])\.([^\W\d_][\w-]{1,62})(?![\w-])(?!\.\w)")
_DOMAIN_TERM = re.compile(r"^(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$")


# --------------------------------------------------------------------------- normalization


@lru_cache(maxsize=8192)
def _fold_char(char: str) -> str:
    folded = unicodedata.normalize("NFKC", _APOSTROPHES.get(char, char)).casefold()
    out = []
    for c in folded:
        c = _APOSTROPHES.get(c, c)
        if c in _CYRILLIC:
            out.append(_CYRILLIC[c])
        elif c in _LATIN:
            out.append(_LATIN[c])
        else:
            out.append("".join(x for x in unicodedata.normalize("NFKD", c) if not unicodedata.combining(x)))
    return "".join(out)


def fold(text: str) -> tuple[str, list[int]]:
    """Folded text plus, for every folded character, the index of the input character it came from."""
    parts: list[str] = []
    origin: list[int] = []
    for index, char in enumerate(text):
        folded = _fold_char(char)
        parts.append(folded)
        origin.extend([index] * len(folded))
    origin.append(len(text))
    return "".join(parts), origin


def normalize(text: str) -> str:
    tokens = (_EDGE.sub("", token) for token in fold(text)[0].split())
    return " ".join(t for t in tokens if t)


def detect_script(value: str) -> str | None:
    """``cyrl`` when the value has Cyrillic letters, ``latn`` when it has other letters, else ``None``."""
    if any("\u0400" <= ch <= "\u04ff" for ch in value):
        return "cyrl"
    if any(ch.isalpha() for ch in value):
        return "latn"
    return None


def _idna(host: str) -> str:
    labels = []
    for label in host.lower().strip(".").split("."):
        if label.isascii():
            labels.append(label)
        else:
            try:
                labels.append(label.encode("idna").decode("ascii"))
            except UnicodeError:
                labels.append(label)
    return ".".join(labels)


def is_domain_term(kind: str, normalized: str) -> bool:
    return kind == "tld" or (kind in DOMAIN_KINDS and _DOMAIN_TERM.match(normalized) is not None)


def normalize_term(kind: str, value: str) -> str:
    """The ``normalized`` column: punycode host names for TLD/domain terms, ``normalize`` for everything else."""
    candidate = value.strip()
    if kind == "tld":
        return _idna(candidate.lstrip("."))
    if kind in DOMAIN_KINDS:
        host = _idna(candidate)
        if _DOMAIN_TERM.match(host):
            return host
    return normalize(candidate)


# --------------------------------------------------------------------------- matching


@dataclass(frozen=True)
class TermSpec:
    id: uuid.UUID
    kind: str
    value: str
    normalized: str
    country: str | None
    weight: int
    aliases: tuple[str, ...] = ()
    enabled: bool = True
    category: str | None = None
    sector: str | None = None

    def with_enabled(self, enabled: bool) -> TermSpec:
        return replace(self, enabled=enabled)


@dataclass(frozen=True)
class Match:
    kind: str
    term_id: uuid.UUID
    value: str
    country: str | None
    weight: int
    span: tuple[int, int]
    category: str | None = None
    sector: str | None = None


def _word_pattern(forms: Iterable[str]) -> str:
    alternatives = sorted({f for f in forms if f}, key=lambda f: (-len(f), f))
    return "|".join(re.escape(f).replace(r"\ ", r"\s+") for f in alternatives)


class Matcher:
    def __init__(self, terms: Iterable[TermSpec]) -> None:
        self.words: dict[str, list[TermSpec]] = {}
        self.domains: dict[str, list[TermSpec]] = {}
        self.tlds: dict[str, list[TermSpec]] = {}
        for term in terms:
            if not term.enabled:
                continue
            for form in (term.normalized, *(normalize_term(term.kind, a) for a in term.aliases)):
                if not form:
                    continue
                if term.kind == "tld":
                    self.tlds.setdefault(form, []).append(term)
                elif is_domain_term(term.kind, form):
                    self.domains.setdefault(form, []).append(term)
                else:
                    self.words.setdefault(form, []).append(term)
        stems = [f for f in self.words if len(f) >= STEM_MIN_LENGTH]
        whole = [f for f in self.words if len(f) < STEM_MIN_LENGTH]
        start = r"(?<!\w)(?<!\w')"
        self._stem = (
            re.compile(rf"{start}({_word_pattern(stems)})(?:\w|'(?=\w)){{0,{STEM_MAX_SUFFIX}}}(?!\w)")
            if stems
            else None
        )
        self._whole = re.compile(rf"{start}({_word_pattern(whole)})(?!\w)(?!'\w)") if whole else None

    def match(self, text: str) -> list[Match]:
        found: list[Match] = []
        folded, origin = fold(text)
        taken: list[tuple[int, int]] = []
        for pattern in (self._stem, self._whole):
            if pattern is None:
                continue
            for m in pattern.finditer(folded):
                start, end = m.span()
                if any(start < t_end and t_start < end for t_start, t_end in taken):
                    continue
                taken.append((start, end))
                span = (origin[start], origin[end - 1] + 1)
                for term in self.words.get(" ".join(m.group(1).split()), ()):
                    found.append(self._match(term, span))
        if self.domains or self.tlds:
            for m in _HOST.finditer(text):
                host = _idna(m.group(1))
                span = m.span(1)
                labels = host.split(".")
                for term in self.tlds.get(labels[-1], ()):
                    found.append(self._match(term, span))
                for i in range(len(labels) - 1):
                    for term in self.domains.get(".".join(labels[i:]), ()):
                        found.append(self._match(term, span))
            for m in _BARE_TLD.finditer(text):
                for term in self.tlds.get(_idna(m.group(1)), ()):
                    found.append(self._match(term, m.span()))
        found.sort(key=lambda x: (x.span, x.kind, x.value))
        return found

    @staticmethod
    def _match(term: TermSpec, span: tuple[int, int]) -> Match:
        return Match(
            kind=term.kind,
            term_id=term.id,
            value=term.value,
            country=term.country,
            weight=term.weight,
            span=span,
            category=term.category,
            sector=term.sector,
        )

    @staticmethod
    def score(matches: Sequence[Match]) -> dict[str, int]:
        weights: dict[str, dict[uuid.UUID, int]] = {}
        for m in matches:
            if m.kind == "keyword":
                continue
            weights.setdefault(m.country or REGION_WIDE, {})[m.term_id] = m.weight
        return {country: min(MAX_SCORE, sum(by_term.values())) for country, by_term in weights.items()}

    @staticmethod
    def categories(matches: Sequence[Match]) -> dict[str, int]:
        """Summed weight of the distinct keyword terms per category (the rules classifier's input)."""
        weights: dict[str, dict[uuid.UUID, int]] = {}
        for m in matches:
            if m.kind == "keyword" and m.category:
                weights.setdefault(m.category, {})[m.term_id] = m.weight
        return {category: sum(by_term.values()) for category, by_term in weights.items()}


# --------------------------------------------------------------------------- per-process cache

_cache: dict[str, Any] = {"stamp": None, "matcher": None}


def invalidate_cache() -> None:
    _cache["stamp"] = None
    _cache["matcher"] = None


async def dictionary_stamp(session: AsyncSession) -> tuple[int, str | None]:
    row = (
        await session.execute(
            select(func.count(RegionalDictionaryTerm.id), func.max(RegionalDictionaryTerm.updated_at))
        )
    ).one()
    return int(row[0]), row[1].isoformat() if row[1] is not None else None


async def load_terms(session: AsyncSession) -> list[TermSpec]:
    rows = await session.execute(select(RegionalDictionaryTerm).where(RegionalDictionaryTerm.enabled.is_(True)))
    return [
        TermSpec(
            id=t.id,
            kind=t.kind,
            value=t.value,
            normalized=t.normalized,
            country=t.country,
            weight=t.weight,
            aliases=tuple(t.aliases or ()),
            category=t.category,
            sector=t.sector,
        )
        for t in rows.scalars()
    ]


async def get_matcher(session: AsyncSession) -> Matcher:
    stamp = await dictionary_stamp(session)
    if _cache["stamp"] != stamp or _cache["matcher"] is None:
        _cache["matcher"] = Matcher(await load_terms(session))
        _cache["stamp"] = stamp
    matcher: Matcher = _cache["matcher"]
    return matcher
