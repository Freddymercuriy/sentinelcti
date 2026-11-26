"""STIX 2.1 objects for IOCs: every produced object must parse with ``allow_custom=False``."""

import datetime as dt
import json
import uuid
from dataclasses import dataclass, field, replace

import pytest
import stix2

from app.intel import stix
from app.models.intel import ioc_id

NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.UTC)

TLP_2_0 = {
    "clear": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "green": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "amber": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "amber+strict": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "red": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}


@dataclass
class FakeIoc:
    type: str
    value: str
    confidence: int = 70
    tlp: str = "clear"
    tags: list[str] = field(default_factory=list)
    threat_types: list[str] = field(default_factory=list)
    malware_families: list[str] = field(default_factory=list)
    attack_techniques: list[str] = field(default_factory=list)
    first_seen: dt.datetime = NOW - dt.timedelta(days=2)
    last_seen: dt.datetime = NOW - dt.timedelta(days=1)
    expires_at: dt.datetime = NOW + dt.timedelta(days=29)
    created_at: dt.datetime | None = NOW - dt.timedelta(days=2)
    updated_at: dt.datetime | None = NOW
    stix: dict = field(default_factory=dict)

    @property
    def id(self) -> uuid.UUID:
        return ioc_id(self.type, self.value)


SHA256 = "e167b20f1acf48f7ce0ae33a218e2c1b300b41c012ededf03e7a3522a4ebe95e"


def parse_all(objects):
    parsed = []
    for obj in objects:
        data = json.loads(obj.serialize()) if hasattr(obj, "serialize") else obj
        parsed.append(stix2.parse(data, allow_custom=False))
    return parsed


@pytest.mark.parametrize(
    ("ioc_type", "value", "pattern", "sco_type"),
    [
        ("ipv4", "45.61.49.78", "[ipv4-addr:value = '45.61.49.78']", "ipv4-addr"),
        ("ipv6", "2606:4700::1111", "[ipv6-addr:value = '2606:4700::1111']", "ipv6-addr"),
        ("domain", "evil.example", "[domain-name:value = 'evil.example']", "domain-name"),
        ("url", "http://evil.example/a'b\\c", "[url:value = 'http://evil.example/a\\'b\\\\c']", "url"),
        ("md5", "7338b335ad5471cb67658f27836374f0", "[file:hashes.MD5 = '7338b335ad5471cb67658f27836374f0']", "file"),
        (
            "sha1",
            "eb0e81598d8526d88cac4695a3e9360cc8fbb331",
            "[file:hashes.'SHA-1' = 'eb0e81598d8526d88cac4695a3e9360cc8fbb331']",
            "file",
        ),
        ("sha256", SHA256, f"[file:hashes.'SHA-256' = '{SHA256}']", "file"),
    ],
)
def test_pattern_and_observable_per_type(ioc_type, value, pattern, sco_type):
    assert stix.pattern_for(ioc_type, value) == pattern
    sco = stix.sco_for(ioc_type, value)
    assert sco.type == sco_type
    assert stix.sco_for(ioc_type, value).id == sco.id  # deterministic (UUIDv5 per STIX 2.1 §2.9)
    ioc = FakeIoc(type=ioc_type, value=value)
    indicator = stix.indicator_for(ioc)
    assert indicator.pattern == pattern
    parse_all(stix.objects_for(ioc))


def test_sco_ids_are_deterministic_and_value_specific():
    a = stix.sco_for("domain", "evil.example")
    assert a.id == stix2.DomainName(value="evil.example").id
    assert a.id != stix.sco_for("domain", "evil2.example").id
    assert stix.sco_for("sha256", SHA256).hashes == {"SHA-256": SHA256}


def test_indicator_properties():
    ioc = FakeIoc(
        type="url",
        value="http://evil.example/payload.exe",
        confidence=83,
        tlp="amber+strict",
        tags=["elf", "mirai"],
        threat_types=["malware_download"],
        malware_families=["Mirai"],
        attack_techniques=["T1105", "T1204.002"],
    )
    ind = stix.indicator_for(ioc)
    assert ind.id == f"indicator--{ioc_id('url', 'http://evil.example/payload.exe')}"
    assert ind.pattern_type == "stix"
    assert ind.valid_from == ioc.first_seen
    assert ind.valid_until == ioc.expires_at
    assert ind.confidence == 83
    assert ind.labels == ["elf", "mirai"]
    assert ind.indicator_types == ["malicious-activity"]
    assert ind.object_marking_refs == [TLP_2_0["amber+strict"]]
    assert ind.created_by_ref == stix.identity().id
    refs = [dict(r) for r in ind.external_references]
    assert refs == [
        {"source_name": "mitre-attack", "external_id": "T1105", "url": "https://attack.mitre.org/techniques/T1105/"},
        {
            "source_name": "mitre-attack",
            "external_id": "T1204.002",
            "url": "https://attack.mitre.org/techniques/T1204/002/",
        },
    ]
    parse_all([ind])


@pytest.mark.parametrize("tlp", list(TLP_2_0))
def test_official_tlp_2_0_marking_ids(tlp):
    assert stix.TLP_MARKING_IDS[tlp] == TLP_2_0[tlp]
    assert stix.indicator_for(FakeIoc(type="domain", value="evil.example", tlp=tlp)).object_marking_refs == [
        TLP_2_0[tlp]
    ]
    definition = stix.tlp_marking_definition(tlp)
    assert definition["id"] == TLP_2_0[tlp]
    parse_all([definition])


@pytest.mark.parametrize(
    ("threat_types", "expected"),
    [
        ([], ["unknown"]),
        (["botnet_cc"], ["malicious-activity"]),
        (["phishing", "payload_delivery"], ["malicious-activity"]),
        (["tor"], ["anonymization"]),
        (["scanning"], ["anomalous-activity"]),
        (["something_new"], ["malicious-activity"]),
    ],
)
def test_indicator_types_from_threat_types(threat_types, expected):
    assert stix.indicator_types_for(threat_types) == expected


def test_identity_is_deterministic():
    assert stix.identity().id == stix.identity().id
    assert stix.identity().identity_class == "system"
    parse_all([stix.identity()])


def test_objects_relationships_and_malware():
    ioc = FakeIoc(type="domain", value="gaga.example", malware_families=["Dridex", "Cobalt Strike"])
    objs = stix.objects_for(ioc)
    parse_all(objs)
    by_type = {}
    for o in objs:
        by_type.setdefault(o.type, []).append(o)
    indicator = by_type["indicator"][0]
    sco = by_type["domain-name"][0]
    rels = {(r.relationship_type, r.source_ref, r.target_ref) for r in by_type["relationship"]}
    assert ("based-on", indicator.id, sco.id) in rels
    malware = {m.name: m for m in by_type["malware"]}
    assert set(malware) == {"Dridex", "Cobalt Strike"}
    assert all(m.is_family for m in malware.values())
    assert malware["Dridex"].id == stix.malware_for("Dridex").id
    assert malware["Dridex"].id == "malware--" + str(uuid.uuid5(stix.SENTINEL_NAMESPACE, "dridex"))
    for m in malware.values():
        assert ("indicates", indicator.id, m.id) in rels
    # deterministic: building twice gives identical objects
    assert [o.id for o in stix.objects_for(ioc)] == [o.id for o in objs]


def test_document_for_is_storable_json():
    ioc = FakeIoc(type="sha256", value=SHA256, malware_families=["RevengeRAT"])
    doc = stix.document_for(ioc)
    json.dumps(doc)
    assert doc["type"] == "bundle"
    assert doc["objects"][0]["id"] == f"indicator--{ioc.id}"
    parse_all(doc["objects"])
    assert stix2.parse(doc, allow_custom=False).type == "bundle"


def test_bundle_for_dedupes_shared_objects_and_validates():
    a = FakeIoc(type="domain", value="a.evil.example", malware_families=["Emotet"], tlp="green")
    b = FakeIoc(type="url", value="http://b.evil.example/x", malware_families=["Emotet"], tlp="amber")
    bundle = stix.bundle_for([a, b])
    assert bundle["type"] == "bundle"
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids))
    assert ids.count(stix.malware_for("Emotet").id) == 1
    assert stix.identity().id in ids
    assert TLP_2_0["green"] in ids and TLP_2_0["amber"] in ids and TLP_2_0["red"] not in ids
    parse_all(bundle["objects"])
    assert stix2.parse(bundle, allow_custom=False).type == "bundle"


def test_bundle_for_prefers_the_stored_document():
    ioc = FakeIoc(type="domain", value="stored.evil.example")
    stored = stix.document_for(replace(ioc, confidence=12))
    ioc.stix = stored
    bundle = stix.bundle_for([ioc])
    indicator = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert indicator["confidence"] == 12


def test_valid_until_is_always_after_valid_from():
    ioc = FakeIoc(type="ipv4", value="8.8.8.8", first_seen=NOW, last_seen=NOW, expires_at=NOW)
    ind = stix.indicator_for(ioc)
    assert ind.valid_until > ind.valid_from
    parse_all([ind])
