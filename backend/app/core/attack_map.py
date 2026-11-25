"""Heuristic MITRE ATT&CK technique suggestions.

These are *suggestions* recorded with ``source: heuristic``; the alert engine validates ids against the
``attack_techniques`` catalogue (synced from MITRE) before storing them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")

THREAT_TYPE_TECHNIQUES: dict[str, tuple[str, ...]] = {
    "botnet_cc": ("T1071",),  # Application Layer Protocol (C2)
    "c2": ("T1071",),
    "command_and_control": ("T1071",),
    "payload_delivery": ("T1105", "T1204"),  # Ingress Tool Transfer, User Execution
    "malware_download": ("T1105", "T1204"),
    "phishing": ("T1566",),  # Phishing
}
EXPOSURE_TECHNIQUES = ("T1078", "T1589.001")  # Valid Accounts; Gather Victim Identity Info: Credentials
KEV_INTERNET_FACING_TECHNIQUES = ("T1190",)  # Exploit Public-Facing Application


def is_technique_id(value: str) -> bool:
    return bool(TECHNIQUE_ID.match(value))


def _unique(values: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for v in values:
        seen.setdefault(v, None)
    return list(seen)


def suggest_for_threat_types(threat_types: Iterable[str]) -> list[str]:
    return _unique(t for tt in threat_types for t in THREAT_TYPE_TECHNIQUES.get(tt.lower(), ()))


def suggest_for_event(
    event_type: str, *, kev: bool = False, internet_facing: bool = False, threat_types: Iterable[str] = ()
) -> list[str]:
    out: list[str] = []
    if event_type == "exposure.detected":
        out.extend(EXPOSURE_TECHNIQUES)
    if event_type.startswith("vuln.") and kev and internet_facing:
        out.extend(KEV_INTERNET_FACING_TECHNIQUES)
    if event_type.startswith("ioc."):
        out.extend(suggest_for_threat_types(threat_types))
    return _unique(out)
