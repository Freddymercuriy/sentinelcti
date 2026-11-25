"""Confidence (noisy-OR + decay) and TTL, ARCHITECTURE.md §5.1/§5.2."""

import datetime as dt

import pytest

from app.intel import scoring
from app.intel.scoring import (
    HALF_LIFE_DAYS,
    TTL_DAYS,
    Evidence,
    confidence_for,
    decay,
    expires_at,
    noisy_or,
    reliability,
    round_half_up,
    ttl_seconds,
)

NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.UTC)


def test_documented_noisy_or_example():
    # URLhaus (r 0.9, c 80) + ThreatFox (r 0.8, c 75), both seen today -> 1 - 0.28 x 0.40 = 0.888 -> 89
    p = noisy_or([(0.9, 80), (0.8, 75)])
    assert p == pytest.approx(0.888)
    assert round_half_up(100 * p) == 89
    score = confidence_for([Evidence(0.9, 80), Evidence(0.8, 75)], ioc_type="url", last_seen=NOW, now=NOW)
    assert (score.base, score.confidence) == (89, 89)


@pytest.mark.parametrize(
    ("grade", "value"), [("A", 1.0), ("B", 0.85), ("C", 0.7), ("D", 0.5), ("E", 0.3), ("F", 0.5), ("b", 0.85)]
)
def test_admiralty_reliability(grade, value):
    assert reliability(grade) == value


def test_unknown_reliability_grade_is_an_error():
    with pytest.raises(ValueError):
        reliability("Z")


@pytest.mark.parametrize(
    ("evidence", "expected_base"),
    [
        ([], 0),
        ([("A", 100)], 100),
        ([("B", 80)], 68),
        ([("C", 50)], 35),
        ([("E", 50)], 15),
        ([("F", 50)], 25),
        ([("C", 50), ("C", 50)], 58),  # 1 - 0.65^2 = 0.5775 -> 58: corroboration raises confidence
        ([("A", 150)], 100),  # out-of-range feed confidence is clamped
        ([("A", -5)], 0),
    ],
)
def test_base_confidence_table(evidence, expected_base):
    items = [Evidence(reliability(g), c) for g, c in evidence]
    assert confidence_for(items, ioc_type="domain", last_seen=NOW, now=NOW).base == expected_base


@pytest.mark.parametrize(
    ("ioc_type", "days", "factor"),
    [
        ("ipv4", 0, 1.0),
        ("ipv4", 7, 0.5),
        ("ipv6", 14, 0.25),
        ("domain", 30, 0.5),
        ("url", 15, 0.5),
        ("md5", 180, 0.5),
        ("sha1", 360, 0.25),
        ("sha256", 90, 0.5**0.5),
        ("url", -3, 1.0),  # last_seen in the future never boosts confidence
    ],
)
def test_decay_table(ioc_type, days, factor):
    assert decay(ioc_type, days) == pytest.approx(factor)


@pytest.mark.parametrize(
    ("ioc_type", "conf", "days_ago", "expected"),
    [
        ("ipv4", 80, 7, 40),
        ("ipv4", 80, 14, 20),
        ("domain", 80, 30, 40),
        ("url", 85, 15, 43),  # 42.5 rounds half up (float noise would give 42)
        ("url", 89, 15, 45),  # 44.5 -> 45
        ("sha256", 100, 0, 100),
    ],
)
def test_decayed_confidence(ioc_type, conf, days_ago, expected):
    score = confidence_for(
        [Evidence(1.0, conf)], ioc_type=ioc_type, last_seen=NOW - dt.timedelta(days=days_ago), now=NOW
    )
    assert score.base == conf
    assert score.confidence == expected


@pytest.mark.parametrize(
    ("value", "expected"), [(0.5, 1), (1.5, 2), (2.5, 3), (44.5, 45), (42.49999999999999, 43), (0.49, 0), (-0.4, 0)]
)
def test_round_half_up(value, expected):
    assert round_half_up(value) == expected


def test_ttl_and_half_life_tables():
    assert TTL_DAYS == {"ipv4": 14, "ipv6": 14, "domain": 60, "url": 30, "md5": 365, "sha1": 365, "sha256": 365}
    assert HALF_LIFE_DAYS == {"ipv4": 7, "ipv6": 7, "domain": 30, "url": 15, "md5": 180, "sha1": 180, "sha256": 180}
    assert ttl_seconds("url") == 30 * 86400
    assert ttl_seconds("url", override=7 * 86400) == 7 * 86400


@pytest.mark.parametrize(
    ("ioc_type", "override", "expected"),
    [
        ("ipv4", None, dt.timedelta(days=14)),
        ("domain", None, dt.timedelta(days=60)),
        ("url", 7 * 86400, dt.timedelta(days=7)),  # URLhaus offline URL
        ("sha256", None, dt.timedelta(days=365)),
    ],
)
def test_expires_at_is_last_seen_plus_ttl(ioc_type, override, expected):
    last_seen = NOW - dt.timedelta(days=1)
    assert expires_at(ioc_type, last_seen, override_ttl=override) == last_seen + expected


def test_unknown_type_is_rejected():
    with pytest.raises(KeyError):
        scoring.ttl_seconds("email")
