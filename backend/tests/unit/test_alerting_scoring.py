"""Pure alert-engine logic: risk per event type, rule severity adjustments, ATT&CK candidates, templates."""

from __future__ import annotations

import hashlib
import uuid

import pytest

from app.alerting import scoring, templates
from app.core import risk
from tests.helpers.alerting_factories import (
    adobe_exposure_payload,
    exposure_payload,
    feed_failed_payload,
    ioc_match_payload,
    ioc_payload,
    kev_added_payload,
    regional_match_payload,
    url_ioc_payload,
    vuln_match_payload,
    vuln_payload,
)

ASSET_ID = uuid.UUID("7d6f0a52-3c1e-4c8e-9a43-2f1b5e0d9c11")

# --------------------------------------------------------------------------- risk per event


def test_vuln_asset_match_uses_cvss_criticality_kev_and_ransomware():
    result = scoring.score_event("vuln.asset_match", vuln_match_payload(ASSET_ID), criticality=5)
    assert result == risk.score_vulnerability(cvss=10.0, criticality=5, kev=True, ransomware_known=True)
    assert (result.score, result.severity) == (100, "critical")


def test_vuln_without_kev_matches_the_architecture_example():
    payload = vuln_match_payload(ASSET_ID, cvss_score=7.5, kev=False, kev_ransomware=None)
    result = scoring.score_event("vuln.asset_match", payload, criticality=2)
    assert (result.score, result.severity) == (60, "medium")


@pytest.mark.parametrize("event_type", ["vuln.created", "vuln.kev_added"])
def test_vuln_events_without_asset_use_the_no_asset_factor(event_type):
    payload = kev_added_payload(cvss_score=5.3, kev=False, kev_ransomware="Unknown")
    result = scoring.score_event(event_type, payload, criticality=None)
    assert result.breakdown["asset_factor"] == 0.9
    assert result.score == 48  # 53 x 0.9 = 47.7


def test_ransomware_bonus_needs_known():
    unknown = scoring.score_event("vuln.created", vuln_payload(kev_ransomware="Unknown"), criticality=None)
    known = scoring.score_event("vuln.created", vuln_payload(kev_ransomware="Known"), criticality=None)
    assert (unknown.breakdown["ransomware_bonus"], known.breakdown["ransomware_bonus"]) == (0, 5)


@pytest.mark.parametrize(("cvss", "expected_base"), [("9.8", 98), (None, 50), (11, 50), ("n/a", 50)])
def test_cvss_is_read_leniently_and_unknown_falls_back_to_five(cvss, expected_base):
    result = scoring.score_event("vuln.created", vuln_payload(cvss_score=cvss, kev=False), criticality=None)
    assert result.breakdown["base"] == expected_base


def test_ioc_asset_match_adds_the_c2_bonus_and_asset_factor():
    result = scoring.score_event("ioc.asset_match", ioc_match_payload(ASSET_ID), criticality=4)
    assert result == risk.score_ioc_match(confidence=75, criticality=4, threat_types=["botnet_cc"])
    assert (result.score, result.severity) == (85, "high")


def test_ioc_created_has_no_asset():
    result = scoring.score_event("ioc.created", url_ioc_payload(), criticality=3)
    assert result == risk.score_ioc_match(confidence=80, criticality=None, threat_types=["malware_download"])


def test_exposure_uses_the_shared_exposure_model():
    result = scoring.score_event("exposure.detected", exposure_payload(ASSET_ID), criticality=3)
    expected = risk.score_exposure(data_classes=["Email addresses", "Passwords"], is_stealer_log=True, criticality=3)
    assert result == expected
    assert result.score == 77


def test_feed_failure_is_a_system_event():
    assert scoring.score_event("feed.failed", feed_failed_payload(), criticality=None) == risk.score_system_event(30)


def test_unknown_event_type_is_rejected():
    with pytest.raises(ValueError):
        scoring.score_event("ioc.updated", {}, criticality=None)


# --------------------------------------------------------------------------- severity adjustments


def test_severity_floor_raises_but_never_lowers():
    medium = risk.score_system_event(50)
    assert scoring.apply_rule_severity(medium, floor="high", override=None)[0] == "high"
    critical = risk.score_system_event(95)
    assert scoring.apply_rule_severity(critical, floor="high", override=None)[0] == "critical"


def test_severity_override_wins():
    severity, breakdown = scoring.apply_rule_severity(risk.score_system_event(95), floor="high", override="low")
    assert severity == "low"
    assert breakdown["severity_from_score"] == "critical"
    assert breakdown["severity_floor"] == "high"
    assert breakdown["severity_override"] == "low"
    assert breakdown["severity"] == "low"
    assert breakdown["model"] == "system"
    assert breakdown["score"] == 95


# --------------------------------------------------------------------------- ATT&CK


def test_techniques_are_the_union_of_rule_event_and_heuristics_with_sources():
    payload = ioc_match_payload(ASSET_ID, attack_techniques=["T1071", "T1573.002"])
    out = scoring.candidate_techniques(
        "ioc.asset_match", payload, rule_techniques=["T1566", "not-a-technique"], internet_facing=False
    )
    assert out == {"T1566": "rule", "T1071": "event", "T1573.002": "event"}


def test_kev_on_internet_facing_asset_suggests_exploit_public_facing_application():
    payload = vuln_match_payload(ASSET_ID)
    exposed = scoring.candidate_techniques("vuln.asset_match", payload, rule_techniques=[], internet_facing=True)
    internal = scoring.candidate_techniques("vuln.asset_match", payload, rule_techniques=[], internet_facing=False)
    assert exposed == {"T1190": "heuristic"}
    assert internal == {}


def test_exposure_suggests_valid_accounts_and_credentials():
    out = scoring.candidate_techniques(
        "exposure.detected", exposure_payload(ASSET_ID), rule_techniques=[], internet_facing=False
    )
    assert out == {"T1078": "heuristic", "T1589.001": "heuristic"}


# --------------------------------------------------------------------------- entity keys + fingerprints


@pytest.mark.parametrize(
    ("event_type", "payload", "key", "entity"),
    [
        (
            "vuln.asset_match",
            vuln_match_payload(ASSET_ID),
            f"vuln:CVE-2024-3400:asset:{ASSET_ID}",
            ("vulnerability", "CVE-2024-3400"),
        ),
        (
            "ioc.asset_match",
            ioc_match_payload(ASSET_ID),
            f"ioc:{ioc_payload()['ioc_id']}:asset:{ASSET_ID}",
            ("ioc", ioc_payload()["ioc_id"]),
        ),
        ("ioc.created", ioc_payload(), f"ioc:{ioc_payload()['ioc_id']}", ("ioc", ioc_payload()["ioc_id"])),
        ("vuln.created", vuln_payload(), "vuln:CVE-2024-3400", ("vulnerability", "CVE-2024-3400")),
        ("vuln.kev_added", kev_added_payload(), "vuln:CVE-2024-3400", ("vulnerability", "CVE-2024-3400")),
        ("feed.failed", feed_failed_payload(source_key="otx", run_id="r-1"), "feed:otx", ("feed_run", "r-1")),
        (
            "regional.asset_match",
            regional_match_payload(ASSET_ID),
            f"regional:2b2b2b2b-0000-4000-8000-000000000002:asset:{ASSET_ID}",
            ("regional_incident", "2b2b2b2b-0000-4000-8000-000000000002"),
        ),
    ],
)
def test_entity_keys(event_type, payload, key, entity):
    assert templates.entity_key(event_type, payload) == key
    assert templates.entity_ref(event_type, payload) == entity


def test_exposure_entity_key():
    payload = exposure_payload(ASSET_ID, exposure_id="1a2b3c4d-0000-4000-8000-000000000001")
    assert templates.entity_key("exposure.detected", payload) == "exposure:1a2b3c4d-0000-4000-8000-000000000001"
    assert templates.entity_ref("exposure.detected", payload) == ("exposure", "1a2b3c4d-0000-4000-8000-000000000001")


def test_entity_key_falls_back_to_the_outbox_entity_id():
    assert templates.entity_key("vuln.created", {}, fallback_id="CVE-2023-4966") == "vuln:CVE-2023-4966"


def test_asset_ids_are_canonicalised_in_keys():
    upper = vuln_match_payload(str(ASSET_ID).upper())
    assert templates.entity_key("vuln.asset_match", upper) == f"vuln:CVE-2024-3400:asset:{ASSET_ID}"


def test_fingerprint_is_sha256_of_rule_and_entity_key():
    rule_id = uuid.uuid4()
    expected = hashlib.sha256(f"{rule_id}|vuln:CVE-2024-3400".encode()).hexdigest()
    assert templates.fingerprint(rule_id, "vuln:CVE-2024-3400") == expected


# --------------------------------------------------------------------------- titles, summaries, evidence


ALL_PAYLOADS = [
    ("vuln.asset_match", vuln_match_payload(ASSET_ID)),
    ("vuln.created", vuln_payload()),
    ("vuln.kev_added", kev_added_payload()),
    ("ioc.asset_match", ioc_match_payload(ASSET_ID)),
    ("ioc.created", url_ioc_payload()),
    ("exposure.detected", exposure_payload(ASSET_ID)),
    ("feed.failed", feed_failed_payload()),
    ("regional.asset_match", regional_match_payload(ASSET_ID)),
]


@pytest.mark.parametrize(("event_type", "payload"), ALL_PAYLOADS)
def test_every_event_type_renders_a_title_and_summary(event_type, payload):
    title, summary = templates.render(event_type, payload, asset_value="vpn.example.com", asset_criticality=4)
    assert 0 < len(title) <= 300
    assert summary


def test_vulnerability_match_title():
    title, summary = templates.render(
        "vuln.asset_match", vuln_match_payload(ASSET_ID), asset_value="fw01.example.com", asset_criticality=5
    )
    assert title == "CVE-2024-3400 (CVSS 10.0, CISA KEV) affects fw01.example.com"
    assert "ransomware" in summary.lower()


def test_kev_added_title_names_the_vulnerability():
    title, _ = templates.render("vuln.kev_added", kev_added_payload())
    assert title == "New CISA KEV entry: CVE-2024-3400 (Palo Alto Networks PAN-OS Command Injection Vulnerability)"


def test_titles_are_capped_at_300_characters():
    long_url = "http://203.0.113.104/" + "a" * 2000
    title, _ = templates.render("ioc.created", url_ioc_payload(value=long_url))
    assert len(title) <= 300
    assert title.endswith("…") or len(title) < 300


def test_exposure_text_never_contains_the_email():
    payload = exposure_payload(ASSET_ID, email_masked="j***@example.com")
    title, summary = templates.render("exposure.detected", payload, asset_value="example.com")
    assert "j***" not in title + summary
    assert "AlienStealerLogs" in title
    assert "stealer" in summary.lower()


def test_sensitive_breach_names_are_not_revealed():
    payload = exposure_payload(ASSET_ID, breach_name="SensitiveSiteBreach", is_sensitive=True)
    title, summary = templates.render("exposure.detected", payload, asset_value="example.com")
    assert "SensitiveSiteBreach" not in title + summary
    assert "sensitive breach" in title.lower()


def test_exposure_evidence_carries_only_the_exposure_id_and_masked_email():
    payload = exposure_payload(ASSET_ID, exposure_id="1a2b3c4d-0000-4000-8000-000000000001")
    assert templates.evidence("exposure.detected", payload) == {
        "exposure_id": "1a2b3c4d-0000-4000-8000-000000000001",
        "email_masked": "j***@example.com",
    }


def test_exposure_evidence_masks_a_full_email_defensively():
    payload = adobe_exposure_payload(ASSET_ID, email_masked="jane.doe@example.com")
    assert templates.evidence("exposure.detected", payload)["email_masked"] == "j***@example.com"


def test_vulnerability_evidence_is_a_payload_subset():
    payload = vuln_match_payload(ASSET_ID, unexpected="x" * 5000)
    ev = templates.evidence("vuln.asset_match", payload)
    assert ev["cve_id"] == "CVE-2024-3400"
    assert ev["asset_id"] == str(ASSET_ID)
    assert ev["match_type"] == "cpe"
    assert "unexpected" not in ev


def test_feed_evidence_truncates_the_error():
    ev = templates.evidence("feed.failed", feed_failed_payload(error="E" * 5000))
    assert len(ev["error"]) <= 500
    assert set(ev) == {"source_key", "run_id", "consecutive_failures", "error"}


def test_regional_match_scoring_follows_severity_claim_and_criticality():
    confirmed = scoring.score_event("regional.asset_match", regional_match_payload(ASSET_ID), criticality=5)
    claim = scoring.score_event("regional.asset_match", regional_match_payload(ASSET_ID, is_claim=True), criticality=5)
    low = scoring.score_event("regional.asset_match", regional_match_payload(ASSET_ID, severity="low"), criticality=1)
    assert confirmed.score > claim.score > low.score
    assert confirmed.breakdown["model"] == "regional_match" and claim.breakdown["claim_penalty"] == 10
    assert risk.score_regional_match(severity="bogus", is_claim=False, criticality=None) == risk.score_regional_match(
        severity="medium", is_claim=False, criticality=None
    )


def test_regional_match_title_names_the_asset_and_the_claim_state():
    title, summary = templates.render(
        "regional.asset_match", regional_match_payload(ASSET_ID, is_claim=True), asset_value="bank-victim.uz"
    )
    assert title == "Regional phishing fraud report mentions bank-victim.uz (unconfirmed claim)"
    assert "UZ" in summary and "masked" in summary
    evidence = templates.evidence("regional.asset_match", regional_match_payload(ASSET_ID))
    assert evidence["matched"] == "bank-victim.uz" and evidence["countries"] == ["UZ"]
