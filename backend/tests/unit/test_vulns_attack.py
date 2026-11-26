"""MITRE ATT&CK bundle parsing (fixture: real enterprise-attack objects, trimmed)."""

import copy

import pytest

from app.vulns import attack
from app.vulns.common import FeedFormatError
from tests.helpers.vulns_factories import load_fixture


def bundle():
    return load_fixture("attack_bundle.json")


def obj(external_id):
    for o in bundle()["objects"]:
        if any(r.get("external_id") == external_id for r in o.get("external_references", [])):
            return o
    raise LookupError(external_id)


def test_a_sub_technique_maps_to_a_catalogue_entry():
    assert attack.parse_attack_pattern(obj("T1566.001")) == attack.Technique(
        id="T1566.001",
        name="Spearphishing Attachment",
        tactics=("initial-access",),
        is_subtechnique=True,
        deprecated=False,
        url="https://attack.mitre.org/techniques/T1566/001",
        attack_version="2.2",
    )


def test_tactics_come_from_mitre_attack_kill_chain_phases_only():
    valid_accounts = copy.deepcopy(obj("T1078"))
    valid_accounts["kill_chain_phases"].append({"kill_chain_name": "lockheed-martin", "phase_name": "delivery"})
    technique = attack.parse_attack_pattern(valid_accounts)
    assert technique.tactics == ("stealth", "persistence", "privilege-escalation", "initial-access")
    assert (technique.is_subtechnique, technique.deprecated) == (False, False)


def test_revoked_and_deprecated_techniques_are_marked_deprecated():
    revoked, deprecated = attack.parse_attack_pattern(obj("T1066")), attack.parse_attack_pattern(obj("T1153"))
    assert (revoked.name, revoked.deprecated, revoked.attack_version) == ("Indicator Removal from Tools", True, "1.1")
    assert (deprecated.name, deprecated.deprecated) == ("Source", True)


def test_objects_that_are_not_valid_attack_patterns_are_skipped():
    phishing = obj("T1566")
    no_mitre_ref = dict(phishing, external_references=[{"source_name": "capec", "external_id": "CAPEC-98"}])
    bad_id = copy.deepcopy(phishing)
    bad_id["external_references"][0]["external_id"] = "T15"
    nameless = dict(phishing, name="  ")
    for candidate in (no_mitre_ref, bad_id, nameless, obj("TA0006"), "not-an-object"):
        assert attack.parse_attack_pattern(candidate) is None


def test_a_bundle_yields_its_techniques_and_counts_the_unusable_ones():
    doc = bundle()
    broken = copy.deepcopy(obj("T1190"))
    broken["external_references"] = []
    doc["objects"].append(broken)

    techniques, rejected = attack.parse_bundle(doc)

    assert [t.id for t in techniques] == ["T1066", "T1078", "T1153", "T1190", "T1566", "T1566.001"]
    assert rejected == 1


@pytest.mark.parametrize(
    "doc",
    [{"type": "bundle"}, {"type": "bundle", "objects": "nope"}, [], {"type": "bundle", "objects": [{"type": "tool"}]}],
)
def test_a_bundle_without_techniques_is_a_format_error(doc):
    with pytest.raises(FeedFormatError):
        attack.parse_bundle(doc)


def test_an_active_object_wins_over_a_revoked_one_with_the_same_id():
    active = obj("T1190")
    revoked = dict(copy.deepcopy(active), revoked=True, name="Exploit Public-Facing Application (old)")
    for objects in ([active, revoked], [revoked, active]):
        [technique], _ = attack.parse_bundle({"type": "bundle", "objects": objects})
        assert (technique.name, technique.deprecated) == ("Exploit Public-Facing Application", False)
