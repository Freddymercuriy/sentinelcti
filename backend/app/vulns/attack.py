"""MITRE ATT&CK Enterprise catalogue sync (``sentinel.feeds.attack_sync``, weekly).

Every ``attack-pattern`` of MITRE's enterprise-attack STIX 2.1 bundle becomes one ``attack_techniques`` row:
the ``mitre-attack`` external id (``T1566``/``T1566.001``) and URL, the name, the tactics (``mitre-attack``
kill-chain phases, in bundle order), ``x_mitre_is_subtechnique``, ``deprecated`` (= ``x_mitre_deprecated`` or
``revoked``) and ``x_mitre_version``. Rows are upserted and never deleted: MITRE deprecates or revokes rather
than removing, and stored IOC/alert tags may still reference old ids.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app.vulns.common import FeedFormatError, clean_text

TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
KILL_CHAIN = "mitre-attack"


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    is_subtechnique: bool
    deprecated: bool
    url: str | None
    attack_version: str | None


def _mitre_reference(obj: dict[str, Any]) -> dict[str, Any] | None:
    for ref in obj.get("external_references") or ():
        if isinstance(ref, dict) and ref.get("source_name") == KILL_CHAIN:
            return ref
    return None


def _tactics(phases: Any) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for phase in phases if isinstance(phases, list) else ():
        if isinstance(phase, dict) and phase.get("kill_chain_name") == KILL_CHAIN:
            if name := clean_text(phase.get("phase_name")):
                seen.setdefault(name, None)
    return tuple(seen)


def parse_attack_pattern(obj: Any) -> Technique | None:
    """One ``attack-pattern`` object; ``None`` when it is something else or has no usable ATT&CK id/name."""
    if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
        return None
    ref = _mitre_reference(obj)
    technique_id = clean_text(ref.get("external_id")) if ref else None
    name = clean_text(obj.get("name"))
    if not technique_id or not TECHNIQUE_ID.match(technique_id) or not name:
        return None
    version = obj.get("x_mitre_version")
    return Technique(
        id=technique_id,
        name=name,
        tactics=_tactics(obj.get("kill_chain_phases")),
        is_subtechnique=bool(obj.get("x_mitre_is_subtechnique")),
        deprecated=bool(obj.get("x_mitre_deprecated")) or bool(obj.get("revoked")),
        url=clean_text(ref.get("url")) if ref else None,
        attack_version=str(version) if version is not None else None,
    )


def parse_bundle(doc: Any) -> tuple[list[Technique], int]:
    """All techniques sorted by id, plus the number of attack-patterns that could not be used."""
    objects = doc.get("objects") if isinstance(doc, dict) else None
    if not isinstance(objects, list):
        raise FeedFormatError("ATT&CK bundle has no 'objects' list")
    techniques: dict[str, Technique] = {}
    rejected = 0
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
            continue
        technique = parse_attack_pattern(obj)
        if technique is None:
            rejected += 1
        elif technique.id not in techniques or techniques[technique.id].deprecated:
            techniques[technique.id] = technique  # an active object wins over a revoked duplicate
    if not techniques:
        raise FeedFormatError("ATT&CK bundle contains no techniques")
    return sorted(techniques.values(), key=lambda t: t.id), rejected
