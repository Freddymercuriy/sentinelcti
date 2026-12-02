"""Risk per alert event (docs/ARCHITECTURE.md §5.3) and ATT&CK candidates (§5.4).

All arithmetic lives in ``app.core.risk``; this module only maps event payloads onto it:

| Event                       | Model                                                                   |
|-----------------------------|-------------------------------------------------------------------------|
| vuln.*                      | score_vulnerability(cvss, criticality, kev, ransomware = "Known")       |
| ioc.asset_match/ioc.created | score_ioc_match(confidence, criticality / None, threat_types)           |
| exposure.detected           | score_exposure(data_classes, is_stealer_log, criticality)               |
| feed.failed                 | score_system_event(30)                                                  |
| regional.asset_match        | score_regional_match(incident severity, is_claim, criticality)          |

Only asset events (``ASSET_EVENT_TYPES``) are weighted by asset criticality; the others use the
"no asset" factor. Payload values are read leniently (a CVSS of ``"9.8"`` is a number, an out-of-range
CVSS counts as unknown) so one malformed event cannot wedge the outbox.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from app.alerting.conditions import ASSET_EVENT_TYPES, as_number
from app.core import attack_map, risk
from app.core.risk import RiskResult, severity_rank

FEED_FAILURE_BASE = 30
VULN_EVENTS = frozenset({"vuln.created", "vuln.kev_added", "vuln.asset_match"})
IOC_EVENTS = frozenset({"ioc.created", "ioc.asset_match"})


def strings(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, (list, tuple)) else []


def cvss_of(payload: Mapping[str, Any]) -> float | None:
    value = as_number(payload.get("cvss_score"))
    if value is None or not 0.0 <= value <= 10.0:
        return None
    return float(value)


def ransomware_known(payload: Mapping[str, Any]) -> bool:
    value = payload.get("kev_ransomware")
    return isinstance(value, str) and value.strip().lower() == "known"


def _confidence(payload: Mapping[str, Any]) -> int:
    value = as_number(payload.get("confidence"))
    return 0 if value is None else max(0, min(100, int(value)))


def score_event(event_type: str, payload: Mapping[str, Any], *, criticality: int | None) -> RiskResult:
    crit = criticality if event_type in ASSET_EVENT_TYPES else None
    if event_type in VULN_EVENTS:
        return risk.score_vulnerability(
            cvss=cvss_of(payload),
            criticality=crit,
            kev=payload.get("kev") is True,
            ransomware_known=ransomware_known(payload),
        )
    if event_type in IOC_EVENTS:
        return risk.score_ioc_match(
            confidence=_confidence(payload), criticality=crit, threat_types=strings(payload.get("threat_types"))
        )
    if event_type == "exposure.detected":
        return risk.score_exposure(
            data_classes=strings(payload.get("data_classes")),
            is_stealer_log=payload.get("is_stealer_log") is True,
            criticality=crit,
        )
    if event_type == "feed.failed":
        return risk.score_system_event(FEED_FAILURE_BASE)
    if event_type == "regional.asset_match":
        severity = payload.get("severity")
        return risk.score_regional_match(
            severity=severity if isinstance(severity, str) else "medium",
            is_claim=payload.get("is_claim") is True,
            criticality=crit,
        )
    raise ValueError("unsupported alert event type")


def apply_rule_severity(result: RiskResult, *, floor: str | None, override: str | None) -> tuple[str, dict[str, Any]]:
    """Rule adjustments: ``severity_floor`` raises (never lowers); ``severity_override`` wins outright.

    The risk score itself is never changed; the breakdown records both the score band and the adjustments.
    """
    severity = result.severity
    if floor and severity_rank(floor) > severity_rank(severity):
        severity = floor
    if override:
        severity = override
    breakdown = {
        **result.breakdown,
        "score": result.score,
        "severity_from_score": result.severity,
        "severity_floor": floor,
        "severity_override": override,
        "severity": severity,
    }
    return severity, breakdown


def candidate_techniques(
    event_type: str, payload: Mapping[str, Any], *, rule_techniques: Iterable[str], internet_facing: bool
) -> dict[str, str]:
    """Technique id -> provenance (``rule`` > ``event`` > ``heuristic``), well-formed ids only, ordered."""
    out: dict[str, str] = {}

    def add(ids: Iterable[Any], source: str) -> None:
        for technique in ids:
            if isinstance(technique, str) and attack_map.is_technique_id(technique):
                out.setdefault(technique, source)

    add(rule_techniques, "rule")
    add(strings(payload.get("attack_techniques")), "event")
    add(
        attack_map.suggest_for_event(
            event_type,
            kev=payload.get("kev") is True,
            internet_facing=internet_facing,
            threat_types=strings(payload.get("threat_types")),
        ),
        "heuristic",
    )
    return out
