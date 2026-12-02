# ruff: noqa: RUF001, RUF002 - the letter tables are Cyrillic and Latin on purpose
"""Language guess without a dependency: script plus distinctive letters (and a few Uzbek Latin words).

* Cyrillic text: ``ў`` -> uz; ``ӣ ӯ ҷ`` -> tg; ``ә ұ і һ`` -> kk; ``ө ү ң`` without ``ғ қ`` -> ky (with them ->
  kk); ``ҳ`` (no Tajik letters) -> uz; ``ғ қ`` alone -> kk; otherwise ru.
* Latin text: ``oʻ gʻ`` in any apostrophe variant, or at least two common Uzbek words -> uz; ``ň ý ä ž`` -> tk;
  other Turkic letters (``ş ç ö ü ğ ı ə``) -> ``None`` (not a language we label); otherwise en.
* ``None`` when there are fewer than ``MIN_LETTERS`` letters.

It is a heuristic for routing and display; the stored ``language`` from the source wins when the source gives one.
"""

from __future__ import annotations

import re

MIN_LETTERS = 20

_CYRILLIC = re.compile(r"[Ѐ-ӿ]")
_LATIN = re.compile(r"[A-Za-zÀ-ɏ]")
_UZ_LATIN_MARK = re.compile(r"[oOgG][ʻʼ'`‘’]")
_UZ_WORDS = frozenset(
    {
        "va",
        "bilan",
        "uchun",
        "haqida",
        "orqali",
        "tomonidan",
        "bo'yicha",
        "xavfsizlik",
        "hujum",
        "hujumlari",
        "ma'lumot",
        "ma'lumotlar",
        "aniqlandi",
        "qayd",
        "etildi",
        "qarshi",
        "yangi",
        "zaiflik",
        "foydalanuvchilar",
        "mijozlari",
        "mijozlariga",
    }
)
_WORD = re.compile(r"[a-z']+")


def _has(text: str, letters: str) -> bool:
    return any(ch in text for ch in letters)


def detect_language(text: str | None) -> str | None:
    if not text:
        return None
    lower = text.lower()
    cyrillic = len(_CYRILLIC.findall(lower))
    latin = len(_LATIN.findall(lower))
    if cyrillic + latin < MIN_LETTERS:
        return None
    if cyrillic >= latin:
        if "ў" in lower:
            return "uz"
        if _has(lower, "ӣӯҷ"):
            return "tg"
        if _has(lower, "әұіһ"):
            return "kk"
        if _has(lower, "өүң"):
            return "kk" if _has(lower, "ғқ") else "ky"
        if "ҳ" in lower:
            return "uz"
        if _has(lower, "ғқ"):
            return "kk"
        return "ru"
    if _UZ_LATIN_MARK.search(text):
        return "uz"
    normalized = re.sub(r"[ʻʼ`‘’]", "'", lower)
    if sum(1 for w in _WORD.findall(normalized) if w in _UZ_WORDS) >= 2:
        return "uz"
    if _has(lower, "ňýäž"):
        return "tk"
    if _has(lower, "şçöüğıə"):
        return None
    return "en"
