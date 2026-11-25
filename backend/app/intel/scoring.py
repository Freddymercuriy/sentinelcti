"""IOC confidence and TTL (docs/ARCHITECTURE.md §5.1, §5.2).

    P          = 1 - prod_s (1 - r_s * c_s / 100)      noisy-OR over the sources that reported the IOC
    decay      = 0.5 ** (days_since_last_seen / half_life(type))
    confidence = clamp(round_half_up(100 * P * decay), 0, 100);  base_confidence = same without decay
    expires_at = last_seen + (source TTL override or the per-type TTL)

All functions are pure; the sink and the nightly decay job share them.
"""

from __future__ import annotations

import datetime as dt
import math
from collections.abc import Iterable
from dataclasses import dataclass
from typing import NamedTuple

RELIABILITY: dict[str, float] = {"A": 1.0, "B": 0.85, "C": 0.7, "D": 0.5, "E": 0.3, "F": 0.5}
TTL_DAYS: dict[str, int] = {"ipv4": 14, "ipv6": 14, "domain": 60, "url": 30, "md5": 365, "sha1": 365, "sha256": 365}
HALF_LIFE_DAYS: dict[str, int] = {
    "ipv4": 7,
    "ipv6": 7,
    "domain": 30,
    "url": 15,
    "md5": 180,
    "sha1": 180,
    "sha256": 180,
}
SECONDS_PER_DAY = 86400


class Evidence(NamedTuple):
    reliability: float  # r_s, 0..1 (Admiralty grade mapped through RELIABILITY)
    confidence: int  # c_s, 0..100 (feed-provided or the source default)


@dataclass(frozen=True)
class Score:
    base: int  # before decay (iocs.base_confidence)
    confidence: int  # after decay (iocs.confidence)


def reliability(grade: str) -> float:
    try:
        return RELIABILITY[grade.upper()]
    except KeyError:
        raise ValueError("unknown reliability grade") from None


def clamp(value: int, low: int = 0, high: int = 100) -> int:
    return max(low, min(high, value))


def round_half_up(value: float) -> int:
    # Rounding to 9 decimals first removes binary noise such as 0.85 * 0.5 * 100 = 42.49999999999999.
    return math.floor(round(value, 9) + 0.5)


def noisy_or(evidence: Iterable[tuple[float, int]]) -> float:
    miss = 1.0
    for r, c in evidence:
        weight = min(1.0, max(0.0, r)) * clamp(int(c)) / 100
        miss *= 1.0 - weight
    return 1.0 - miss


def decay(ioc_type: str, days_since_last_seen: float) -> float:
    return 0.5 ** (max(0.0, days_since_last_seen) / HALF_LIFE_DAYS[ioc_type])


def days_between(earlier: dt.datetime, later: dt.datetime) -> float:
    return (later - earlier).total_seconds() / SECONDS_PER_DAY


def confidence_for(
    evidence: Iterable[tuple[float, int]], *, ioc_type: str, last_seen: dt.datetime, now: dt.datetime
) -> Score:
    p = noisy_or(evidence)
    factor = decay(ioc_type, days_between(last_seen, now))
    return Score(base=clamp(round_half_up(100 * p)), confidence=clamp(round_half_up(100 * p * factor)))


def ttl_seconds(ioc_type: str, override: int | None = None) -> int:
    default = TTL_DAYS[ioc_type] * SECONDS_PER_DAY
    return int(override) if override and override > 0 else default


def expires_at(ioc_type: str, last_seen: dt.datetime, *, override_ttl: int | None = None) -> dt.datetime:
    return last_seen + dt.timedelta(seconds=ttl_seconds(ioc_type, override_ttl))
