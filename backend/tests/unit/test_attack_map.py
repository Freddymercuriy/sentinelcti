from app.core.attack_map import is_technique_id, suggest_for_event, suggest_for_threat_types


def test_technique_id_format():
    assert is_technique_id("T1566") and is_technique_id("T1589.001")
    assert not is_technique_id("T15") and not is_technique_id("t1566") and not is_technique_id("T1566.1")


def test_threat_type_suggestions_are_unique_and_ordered():
    assert suggest_for_threat_types(["botnet_cc", "c2", "payload_delivery"]) == ["T1071", "T1105", "T1204"]
    assert suggest_for_threat_types(["unknown"]) == []


def test_event_suggestions():
    assert suggest_for_event("exposure.detected") == ["T1078", "T1589.001"]
    assert suggest_for_event("vuln.asset_match", kev=True, internet_facing=True) == ["T1190"]
    assert suggest_for_event("vuln.asset_match", kev=True, internet_facing=False) == []
    assert suggest_for_event("ioc.asset_match", threat_types=["phishing"]) == ["T1566"]
