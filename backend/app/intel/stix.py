"""STIX 2.1 representation of IOCs (built and validated with the ``stix2`` library).

Per IOC: an Indicator (``indicator--<IOC uuid5>``), the observable SCO (deterministic UUIDv5 id per STIX 2.1
§2.9), a ``based-on`` Relationship (indicator -> SCO), one family Malware SDO per malware family
(``malware--uuid5(name)``) and an ``indicates`` Relationship (indicator -> malware). Every object is created by
the deterministic SentinelCTI Identity and the indicator/relationships carry the official TLP 2.0 marking.

``document_for`` is what ``iocs.stix`` stores; ``bundle_for`` assembles an export bundle from stored documents
(rebuilding when absent), de-duplicating shared objects and adding the identity and TLP definitions.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from collections.abc import Iterable, Sequence
from functools import lru_cache
from typing import Any, Protocol

import stix2

from app.models.intel import IOC_NAMESPACE

SENTINEL_NAMESPACE = uuid.uuid5(IOC_NAMESPACE, "stix")
EPOCH = dt.datetime(2024, 1, 1, tzinfo=dt.UTC)  # created/modified of the static SentinelCTI objects

# Official TLP 2.0 marking definitions (OASIS cti-stix-common-objects, extension-definition--60a3c5c5-...).
TLP_EXTENSION_ID = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
TLP_MARKING_IDS: dict[str, str] = {
    "clear": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "green": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "amber": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "amber+strict": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "red": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}

_HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
_HASH_PATH = {"md5": "MD5", "sha1": "'SHA-1'", "sha256": "'SHA-256'"}
_SCO_TYPES = {"ipv4": "ipv4-addr", "ipv6": "ipv6-addr", "domain": "domain-name", "url": "url"}

# threat type (lower_snake_case, as produced by connectors) -> STIX indicator-type-ov
_INDICATOR_TYPES = {
    "anonymization": "anonymization",
    "tor": "anonymization",
    "tor_exit": "anonymization",
    "proxy": "anonymization",
    "vpn": "anonymization",
    "scanning": "anomalous-activity",
    "scanner": "anomalous-activity",
    "bruteforce": "anomalous-activity",
    "compromised": "compromised",
    "benign": "benign",
}


class IndicatorLike(Protocol):
    """Read-only view satisfied by ``app.models.Ioc`` rows and the sink's ``IocState``."""

    @property
    def id(self) -> Any: ...
    @property
    def type(self) -> str: ...
    @property
    def value(self) -> str: ...
    @property
    def confidence(self) -> int: ...
    @property
    def tlp(self) -> str: ...
    @property
    def tags(self) -> Sequence[str]: ...
    @property
    def threat_types(self) -> Sequence[str]: ...
    @property
    def malware_families(self) -> Sequence[str]: ...
    @property
    def attack_techniques(self) -> Sequence[str]: ...
    @property
    def first_seen(self) -> dt.datetime: ...
    @property
    def last_seen(self) -> dt.datetime: ...
    @property
    def expires_at(self) -> dt.datetime: ...
    @property
    def created_at(self) -> dt.datetime | None: ...
    @property
    def updated_at(self) -> dt.datetime | None: ...
    @property
    def stix(self) -> dict[str, Any]: ...


def _uuid5(name: str) -> str:
    return str(uuid.uuid5(SENTINEL_NAMESPACE, name))


def _quote(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _json(obj: Any) -> dict[str, Any]:
    return json.loads(obj.serialize())


@lru_cache(maxsize=1)
def identity() -> stix2.Identity:
    return stix2.Identity(
        id=f"identity--{_uuid5('sentinelcti')}",
        name="SentinelCTI",
        identity_class="system",
        description="SentinelCTI threat-intelligence platform",
        created=EPOCH,
        modified=EPOCH,
    )


def tlp_marking_definition(tlp: str) -> dict[str, Any]:
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP_MARKING_IDS[tlp],
        "created": "2022-10-01T00:00:00.000Z",
        "name": f"TLP:{tlp.upper()}",
        "extensions": {TLP_EXTENSION_ID: {"extension_type": "property-extension", "tlp_2_0": tlp}},
    }


def pattern_for(ioc_type: str, value: str) -> str:
    if ioc_type in _HASH_PATH:
        return f"[file:hashes.{_HASH_PATH[ioc_type]} = {_quote(value)}]"
    return f"[{_SCO_TYPES[ioc_type]}:value = {_quote(value)}]"


def sco_for(ioc_type: str, value: str) -> Any:
    if ioc_type == "ipv4":
        return stix2.IPv4Address(value=value)
    if ioc_type == "ipv6":
        return stix2.IPv6Address(value=value)
    if ioc_type == "domain":
        return stix2.DomainName(value=value)
    if ioc_type == "url":
        return stix2.URL(value=value)
    if ioc_type in _HASH_NAMES:
        return stix2.File(hashes={_HASH_NAMES[ioc_type]: value})
    raise ValueError("unsupported indicator type")


def indicator_types_for(threat_types: Iterable[str]) -> list[str]:
    types = {_INDICATOR_TYPES.get(t.lower(), "malicious-activity") for t in threat_types}
    return sorted(types) or ["unknown"]


def attack_reference(technique_id: str) -> dict[str, str]:
    path = technique_id.replace(".", "/")
    return {
        "source_name": "mitre-attack",
        "external_id": technique_id,
        "url": f"https://attack.mitre.org/techniques/{path}/",
    }


def malware_for(name: str) -> stix2.Malware:
    return stix2.Malware(
        id=f"malware--{_uuid5(name.strip().lower())}",
        name=name,
        is_family=True,
        created=EPOCH,
        modified=EPOCH,
        created_by_ref=identity().id,
    )


def _times(ioc: IndicatorLike) -> tuple[dt.datetime, dt.datetime]:
    created = ioc.created_at or ioc.first_seen
    modified = max(ioc.updated_at or ioc.last_seen, created)
    return created, modified


def indicator_for(ioc: IndicatorLike) -> stix2.Indicator:
    created, modified = _times(ioc)
    valid_until = ioc.expires_at if ioc.expires_at > ioc.first_seen else ioc.first_seen + dt.timedelta(seconds=1)
    kwargs: dict[str, Any] = {
        "id": f"indicator--{ioc.id}",
        "created": created,
        "modified": modified,
        "name": ioc.value,
        "pattern": pattern_for(ioc.type, ioc.value),
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "valid_from": ioc.first_seen,
        "valid_until": valid_until,
        "confidence": ioc.confidence,
        "indicator_types": indicator_types_for(ioc.threat_types),
        "object_marking_refs": [TLP_MARKING_IDS[ioc.tlp]],
        "created_by_ref": identity().id,
    }
    if ioc.tags:
        kwargs["labels"] = list(ioc.tags)
    if ioc.attack_techniques:
        kwargs["external_references"] = [attack_reference(t) for t in ioc.attack_techniques]
    return stix2.Indicator(**kwargs)


def _relationship(indicator: stix2.Indicator, relationship_type: str, target_id: str) -> stix2.Relationship:
    return stix2.Relationship(
        id=f"relationship--{_uuid5(f'{indicator.id}|{relationship_type}|{target_id}')}",
        relationship_type=relationship_type,
        source_ref=indicator.id,
        target_ref=target_id,
        created=indicator.created,
        modified=indicator.modified,
        created_by_ref=identity().id,
        object_marking_refs=list(indicator.object_marking_refs),
    )


def objects_for(ioc: IndicatorLike) -> list[Any]:
    indicator = indicator_for(ioc)
    sco = sco_for(ioc.type, ioc.value)
    objects: list[Any] = [indicator, sco, _relationship(indicator, "based-on", sco.id)]
    for family in dict.fromkeys(ioc.malware_families):
        malware = malware_for(family)
        objects.extend([malware, _relationship(indicator, "indicates", malware.id)])
    return objects


def document_for(ioc: IndicatorLike) -> dict[str, Any]:
    """JSON stored in ``iocs.stix``: a bundle with the indicator first."""
    return {
        "type": "bundle",
        "id": f"bundle--{_uuid5(f'ioc:{ioc.id}')}",
        "objects": [_json(o) for o in objects_for(ioc)],
    }


def stored_objects(ioc: IndicatorLike) -> list[dict[str, Any]]:
    """Objects of the stored ``iocs.stix`` document, rebuilt from the row when absent."""
    stored = ioc.stix if isinstance(ioc.stix, dict) else {}
    doc = stored if stored.get("objects") else document_for(ioc)
    return list(doc["objects"])


def prelude_objects() -> list[dict[str, Any]]:
    """Identity + every TLP 2.0 definition: the head of a streamed export bundle."""
    return [_json(identity()), *(tlp_marking_definition(tlp) for tlp in TLP_MARKING_IDS)]


def bundle_for(iocs: Iterable[IndicatorLike]) -> dict[str, Any]:
    objects: dict[str, dict[str, Any]] = {}
    for ioc in iocs:
        for obj in stored_objects(ioc):
            objects.setdefault(obj["id"], obj)
    used = {ref for obj in objects.values() for ref in obj.get("object_marking_refs", ())}
    markings = [tlp_marking_definition(tlp) for tlp, ref in TLP_MARKING_IDS.items() if ref in used]
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": [_json(identity()), *markings, *objects.values()],
    }
