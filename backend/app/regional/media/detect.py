# ruff: noqa: RUF001 - the labels are multilingual on purpose (Cyrillic and Latin look-alikes are distinct letters)
"""Personal-document and people-list detector over the OCR text of an image (a heuristic that errs towards
"personal").

Reason codes (any one sets ``contains_personal_data``):

* ``mrz``: a machine-readable zone (ICAO 9303): two or more consecutive lines of 28-46 characters from
  ``[A-Z0-9<]`` with several ``<`` fillers (spaces that OCR inserts are ignored), or one such line that starts
  like a passport or ID card (``P<``, ``I<``, ``ID``, ``AC``, ``A<``, ``C<``) followed by a three-letter code;
* ``id_document``: at least two distinct identity-document field labels (passport, ID card, date or place of birth,
  nationality, personal number, surname ...) in English, Russian, Uzbek (Latin or Cyrillic), Kazakh, Kyrgyz or
  Tajik;
* ``people_list``: the masked text holds at least three personal-data placeholders (e-mail, phone, card, national
  id, passport, secret, address), or at least two national ids or passport numbers.

A positive result means: the image is never sent to an LLM, its file is deleted at once, and its item goes to
review. Only the masked OCR text and the reason code are kept.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

_APOSTROPHES = str.maketrans({c: "'" for c in "ʻʼ`‘’´"})
_MRZ_LINE = re.compile(r"^[A-Z0-9<]{28,46}$")
_MRZ_START = re.compile(r"^(?:P[A-Z<]|I[A-Z<]|ID|AC|A<|C<)[A-Z<]{3}")
MIN_MRZ_FILLERS = 3

ID_LABELS = (
    # English
    "passport",
    "identity card",
    "id card",
    "date of birth",
    "place of birth",
    "nationality",
    "personal no",
    "personal number",
    "surname",
    "given names",
    "date of issue",
    "date of expiry",
    "issuing authority",
    # Russian
    "паспорт",
    "удостоверение личности",
    "дата рождения",
    "место рождения",
    "гражданство",
    "национальность",
    "личный номер",
    "фамилия",
    "отчество",
    "дата выдачи",
    "срок действия",
    "кем выдан",
    # Uzbek (Latin)
    "pasport",
    "shaxsiy guvohnoma",
    "id-karta",
    "tug'ilgan sana",
    "tug'ilgan sanasi",
    "tug'ilgan joyi",
    "fuqaroligi",
    "familiyasi",
    "otasining ismi",
    "berilgan sana",
    "amal qilish muddati",
    "jshshir",
    "shaxsiy raqam",
    # Uzbek (Cyrillic)
    "шахсий гувоҳнома",
    "туғилган сана",
    "туғилган санаси",
    "туғилган жойи",
    "фуқаролиги",
    "фамилияси",
    "отасининг исми",
    "жшшир",
    "шахсий рақам",
    # Kazakh
    "төлқұжат",
    "жеке куәлік",
    "туған күні",
    "туған жері",
    "азаматтығы",
    "әкесінің аты",
    "жсн",
    "берілген күні",
    "қолданылу мерзімі",
    # Kyrgyz
    "id-карта",
    "туулган күнү",
    "туулган жери",
    "жарандыгы",
    "фамилиясы",
    "атасынын аты",
    "жеке номери",
    "берилген күнү",
    # Tajik
    "шиноснома",
    "санаи таваллуд",
    "ҷойи таваллуд",
    "шаҳрвандӣ",
    "номи падар",
    "рақами шахсӣ",
    "санаи додан",
)
_LABELS = tuple((label, re.compile(rf"(?<!\w){re.escape(label)}(?!\w)")) for label in ID_LABELS)
MIN_ID_LABELS = 2
MIN_PLACEHOLDERS = 3
MIN_ID_NUMBERS = 2
PERSONAL_CATEGORIES = ("email", "phone", "card", "national_id", "passport", "secret", "address")


@dataclass(frozen=True)
class Verdict:
    personal: bool
    reason: str | None = None  # mrz, id_document or people_list


def _mrz_lines(text: str) -> list[bool]:
    flags = []
    for raw in text.splitlines():
        line = raw.replace(" ", "").strip().upper()
        flags.append(bool(_MRZ_LINE.match(line)) and line.count("<") >= MIN_MRZ_FILLERS)
    return flags


def has_mrz(text: str) -> bool:
    lines = [raw.replace(" ", "").strip().upper() for raw in text.splitlines()]
    flags = _mrz_lines(text)
    for index, flag in enumerate(flags):
        if not flag:
            continue
        if index + 1 < len(flags) and flags[index + 1]:
            return True
        if _MRZ_START.match(lines[index]):
            return True
    return False


def id_labels(text: str) -> set[str]:
    folded = text.casefold().translate(_APOSTROPHES)
    folded = " ".join(folded.split())
    return {label for label, pattern in _LABELS if pattern.search(folded)}


def assess(raw_text: str, redaction_counts: Mapping[str, int]) -> Verdict:
    """Classify the raw OCR text of one image (and the counts its masking produced)."""
    if has_mrz(raw_text):
        return Verdict(True, "mrz")
    if len(id_labels(raw_text)) >= MIN_ID_LABELS:
        return Verdict(True, "id_document")
    placeholders = sum(int(redaction_counts.get(c, 0)) for c in PERSONAL_CATEGORIES)
    numbers = int(redaction_counts.get("national_id", 0)) + int(redaction_counts.get("passport", 0))
    if placeholders >= MIN_PLACEHOLDERS or numbers >= MIN_ID_NUMBERS:
        return Verdict(True, "people_list")
    return Verdict(False)
