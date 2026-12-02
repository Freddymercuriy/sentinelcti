"""64-bit SimHash (Charikar) over word 3-shingles of the normalized title + snippet, in-house (no dependency).

Words are the dictionary's folded form (``app.regional.dictionary.normalize``: case, diacritics, apostrophe and
Cyrillic/Latin look-alike folding), so trivial spelling and casing differences do not move the hash. Each shingle is
hashed with BLAKE2b (8 bytes); the 64 bit columns are summed with +1/-1 and the sign gives the bit. Texts with fewer
than three words use the words themselves. Near-duplicates have a small Hamming distance; the clusterer joins items
within ``CLUSTER_MAX_DISTANCE`` (3) bits over 7 days. Stored signed (``BIGINT``).
"""

from __future__ import annotations

import hashlib
import re

from app.regional.dictionary import normalize

BITS = 64
SHINGLE = 3
_WORD = re.compile(r"\w+")


def _unsigned(h: int) -> int:
    return h & ((1 << BITS) - 1)


def to_signed(h: int) -> int:
    h = _unsigned(h)
    return h - (1 << BITS) if h >= 1 << (BITS - 1) else h


def simhash(text: str) -> int | None:
    """The signed 64-bit SimHash, or ``None`` for a text without words."""
    words = _WORD.findall(normalize(text))
    if not words:
        return None
    shingles = [" ".join(words[i : i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)] or words
    columns = [0] * BITS
    for shingle in shingles:
        h = int.from_bytes(hashlib.blake2b(shingle.encode(), digest_size=8).digest(), "big")
        for bit in range(BITS):
            columns[bit] += 1 if h >> bit & 1 else -1
    value = sum(1 << bit for bit in range(BITS) if columns[bit] > 0)
    return to_signed(value)


def hamming(a: int, b: int) -> int:
    return (_unsigned(a) ^ _unsigned(b)).bit_count()
