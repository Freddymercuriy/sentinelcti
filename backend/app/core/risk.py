"""Risk scoring shared by alerting and exposure handling (docs/ARCHITECTURE.md §5.3).

    risk = clamp(round_half_up(base x asset_factor + bonuses), 0, 100)
    asset_factor = 0.6 + 0.1 x criticality   (no asset → 0.9)

Arithmetic uses integer tenths for the asset factor so results are reproducible.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

SEVERITY_BANDS: tuple[tuple[int, str], ...] = ((90, "critical"), (70, "high"), (40, "medium"), (15, "low"))
SEVERITIES = ("info", "low", "medium", "high", "critical")
C2_THREAT_TYPES = frozenset({"botnet_cc", "c2", "command_and_control"})
PASSWORD_CLASSES = frozenset({"passwords", "historical passwords"})
CREDENTIAL_CLASSES = frozenset(
    {"auth tokens", "security questions and answers", "password hints", "pins", "account pins", "session tokens"}
)


@dataclass(frozen=True)
class RiskResult:
    score: int
    severity: str
    breakdown: dict[str, Any] = field(default_factory=dict)


def severity_for(score: int) -> str:
    for threshold, name in SEVERITY_BANDS:
        if score >= threshold:
            return name
    return "info"


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def _factor_tenths(criticality: int | None) -> int:
    if criticality is None:
        return 9
    if not 1 <= criticality <= 5:
        raise ValueError("criticality must be between 1 and 5")
    return 6 + criticality


def asset_factor(criticality: int | None) -> float:
    return _factor_tenths(criticality) / 10


def _round_half_up(x: float) -> int:
    return math.floor(x + 0.5)


def _result(raw: float, breakdown: dict[str, Any]) -> RiskResult:
    score = max(0, min(100, _round_half_up(raw)))
    breakdown["raw"] = round(raw, 2)
    return RiskResult(score=score, severity=severity_for(score), breakdown=breakdown)


def score_vulnerability(
    *, cvss: float | None, criticality: int | None, kev: bool, ransomware_known: bool
) -> RiskResult:
    if cvss is not None and not 0.0 <= cvss <= 10.0:
        raise ValueError("cvss must be between 0 and 10")
    base = _round_half_up((cvss if cvss is not None else 5.0) * 10)
    tenths = _factor_tenths(criticality)
    kev_bonus = 15 if kev else 0
    ransomware_bonus = 5 if ransomware_known else 0
    raw = base * tenths / 10 + kev_bonus + ransomware_bonus
    return _result(
        raw,
        {
            "model": "vulnerability",
            "cvss": cvss,
            "base": base,
            "asset_criticality": criticality,
            "asset_factor": tenths / 10,
            "kev_bonus": kev_bonus,
            "ransomware_bonus": ransomware_bonus,
        },
    )


def score_ioc_match(*, confidence: int, criticality: int | None, threat_types: Iterable[str]) -> RiskResult:
    c2_bonus = 10 if C2_THREAT_TYPES & {t.lower() for t in threat_types} else 0
    tenths = _factor_tenths(criticality)
    raw = (confidence + c2_bonus) * tenths / 10
    return _result(
        raw,
        {
            "model": "ioc_match",
            "base": confidence,
            "c2_bonus": c2_bonus,
            "asset_criticality": criticality,
            "asset_factor": tenths / 10,
        },
    )


def exposure_base(data_classes: Iterable[str], is_stealer_log: bool) -> int:
    classes = {c.strip().lower() for c in data_classes}
    if is_stealer_log:
        return 85
    if classes & PASSWORD_CLASSES:
        return 75
    if classes & CREDENTIAL_CLASSES:
        return 60
    return 30


def score_exposure(*, data_classes: Iterable[str], is_stealer_log: bool, criticality: int | None) -> RiskResult:
    base = exposure_base(data_classes, is_stealer_log)
    tenths = _factor_tenths(criticality)
    return _result(
        base * tenths / 10,
        {"model": "exposure", "base": base, "asset_criticality": criticality, "asset_factor": tenths / 10},
    )


def score_system_event(base: int) -> RiskResult:
    """Platform events (e.g. a failing feed) are not weighted by asset criticality."""
    return _result(float(base), {"model": "system", "base": base})


REGIONAL_SEVERITY_BASE = {"info": 20, "low": 35, "medium": 50, "high": 70, "critical": 85}
REGIONAL_CLAIM_PENALTY = 10


def score_regional_match(*, severity: str, is_claim: bool, criticality: int | None) -> RiskResult:
    """A published regional report names an organization asset: incident severity, less for an unconfirmed claim,
    weighted by the asset's criticality."""
    base = REGIONAL_SEVERITY_BASE.get(severity, REGIONAL_SEVERITY_BASE["medium"])
    penalty = REGIONAL_CLAIM_PENALTY if is_claim else 0
    tenths = _factor_tenths(criticality)
    return _result(
        (base - penalty) * tenths / 10,
        {
            "model": "regional_match",
            "base": base,
            "claim_penalty": penalty,
            "asset_criticality": criticality,
            "asset_factor": tenths / 10,
        },
    )
