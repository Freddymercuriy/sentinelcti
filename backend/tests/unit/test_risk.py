import pytest

from app.core.risk import (
    asset_factor,
    score_exposure,
    score_ioc_match,
    score_system_event,
    score_vulnerability,
    severity_for,
)


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (100, "critical"),
        (90, "critical"),
        (89, "high"),
        (70, "high"),
        (69, "medium"),
        (40, "medium"),
        (39, "low"),
        (15, "low"),
        (14, "info"),
        (0, "info"),
    ],
)
def test_severity_bands(score, severity):
    assert severity_for(score) == severity


@pytest.mark.parametrize(("criticality", "factor"), [(1, 0.7), (2, 0.8), (3, 0.9), (4, 1.0), (5, 1.1), (None, 0.9)])
def test_asset_factor(criticality, factor):
    assert asset_factor(criticality) == pytest.approx(factor)


@pytest.mark.parametrize("criticality", [0, 6, -1])
def test_asset_factor_rejects_out_of_range(criticality):
    with pytest.raises(ValueError):
        asset_factor(criticality)


@pytest.mark.parametrize(
    ("cvss", "criticality", "kev", "ransomware", "score", "severity"),
    [
        (10.0, 5, True, False, 100, "critical"),  # CVE-2024-3400 on a criticality-5 firewall
        (9.8, 3, True, False, 100, "critical"),
        (7.5, 2, False, False, 60, "medium"),
        (5.3, 1, False, False, 37, "low"),
        (None, None, False, False, 45, "medium"),  # unknown CVSS counts as 5.0
        (8.0, 3, True, True, 92, "critical"),
        (0.0, 5, False, False, 0, "info"),
    ],
)
def test_vulnerability_scoring(cvss, criticality, kev, ransomware, score, severity):
    r = score_vulnerability(cvss=cvss, criticality=criticality, kev=kev, ransomware_known=ransomware)
    assert (r.score, r.severity) == (score, severity)
    assert {"base", "asset_factor", "kev_bonus", "ransomware_bonus", "raw"} <= r.breakdown.keys()


def test_vulnerability_rejects_invalid_cvss():
    with pytest.raises(ValueError):
        score_vulnerability(cvss=11.0, criticality=3, kev=False, ransomware_known=False)


def test_ioc_match_adds_c2_bonus():
    r = score_ioc_match(confidence=70, criticality=5, threat_types=["botnet_cc"])
    assert (r.score, r.severity) == (88, "high")
    assert r.breakdown["c2_bonus"] == 10


def test_ioc_match_without_c2():
    r = score_ioc_match(confidence=60, criticality=3, threat_types=["payload_delivery"])
    assert (r.score, r.severity) == (54, "medium")


@pytest.mark.parametrize(
    ("data_classes", "stealer", "criticality", "score"),
    [
        (["Email addresses", "Passwords"], False, 3, 68),
        (["Email addresses"], False, 3, 27),
        (["Email addresses", "Security questions and answers"], False, 3, 54),
        (["Email addresses"], True, 5, 94),
    ],
)
def test_exposure_scoring(data_classes, stealer, criticality, score):
    r = score_exposure(data_classes=data_classes, is_stealer_log=stealer, criticality=criticality)
    assert r.score == score
    assert r.breakdown["base"] in (85, 75, 60, 30)


def test_system_event_score_is_not_asset_weighted():
    r = score_system_event(30)
    assert (r.score, r.severity) == (30, "low")
