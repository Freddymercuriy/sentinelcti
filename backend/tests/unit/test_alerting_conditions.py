"""Rule condition DSL: field registry, strict validation with JSON-path locations, pure evaluation."""

from __future__ import annotations

import pytest

from app.alerting.conditions import (
    FIELD_REGISTRY,
    MAX_DEPTH,
    MAX_LEAVES,
    OPERATORS_BY_TYPE,
    build_context,
    evaluate,
    explain,
    schema,
    validate_conditions,
)
from app.models.alerting import ALERT_EVENT_TYPES
from app.models.foundation import ASSET_TYPES, ENVIRONMENTS
from app.models.intel import FEED_KEYS
from tests.helpers.alerting_factories import feed_failed_payload


def leaf(field: str, op: str, value=None, **extra):
    node = {"field": field, "op": op, **extra}
    if value is not None or op != "exists":
        node["value"] = value
    return node


# --------------------------------------------------------------------------- registry


def test_registry_covers_every_alert_event_type():
    assert set(FIELD_REGISTRY) == set(ALERT_EVENT_TYPES)


@pytest.mark.parametrize(
    ("event_type", "expected"),
    [
        (
            "ioc.created",
            {
                "ioc.type",
                "ioc.confidence",
                "ioc.sources",
                "ioc.tags",
                "ioc.threat_types",
                "ioc.malware_families",
                "ioc.tlp",
            },
        ),
        (
            "vuln.created",
            {"cve.cvss", "cve.severity", "cve.kev", "cve.ransomware", "cve.vendor", "cve.product", "cve.cwe"},
        ),
        (
            "exposure.detected",
            {
                "breach.data_classes",
                "breach.is_sensitive",
                "breach.is_verified",
                "breach.is_stealer_log",
                "breach.added_days_ago",
            },
        ),
        ("feed.failed", {"feed.source_key", "feed.consecutive_failures"}),
        (
            "regional.asset_match",
            {"regional.category", "regional.severity", "regional.countries", "regional.is_claim", "regional.matched"},
        ),
    ],
)
def test_registry_uses_data_model_field_names(event_type, expected):
    assert expected <= set(FIELD_REGISTRY[event_type])


@pytest.mark.parametrize("event_type", ALERT_EVENT_TYPES)
def test_every_event_type_exposes_risk_fields(event_type):
    assert FIELD_REGISTRY[event_type]["risk_score"].type == "number"
    assert FIELD_REGISTRY[event_type]["severity"].enum == ("info", "low", "medium", "high", "critical")


@pytest.mark.parametrize(
    "event_type", ["ioc.asset_match", "vuln.asset_match", "exposure.detected", "regional.asset_match"]
)
def test_asset_fields_exist_only_for_events_with_an_asset(event_type):
    fields = FIELD_REGISTRY[event_type]
    assert fields["asset.criticality"].type == "number"
    assert fields["asset.internet_facing"].type == "boolean"
    assert fields["asset.environment"].enum == ENVIRONMENTS
    assert fields["asset.type"].enum == ASSET_TYPES
    assert fields["asset.tags"].type == "string_list"


@pytest.mark.parametrize("event_type", ["ioc.created", "vuln.created", "vuln.kev_added", "feed.failed"])
def test_events_without_asset_have_no_asset_fields(event_type):
    assert not [name for name in FIELD_REGISTRY[event_type] if name.startswith("asset.")]


def test_every_field_type_has_operators_and_labels():
    for fields in FIELD_REGISTRY.values():
        for spec in fields.values():
            assert spec.type in OPERATORS_BY_TYPE
            assert spec.label
            assert (spec.enum is not None) == (spec.type == "enum")


def test_operator_sets_per_type():
    assert OPERATORS_BY_TYPE["number"] == ("eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "exists")
    assert OPERATORS_BY_TYPE["boolean"] == ("eq", "ne", "exists")
    assert "contains" in OPERATORS_BY_TYPE["string"] and "starts_with" in OPERATORS_BY_TYPE["string"]
    assert "gt" not in OPERATORS_BY_TYPE["string"]
    assert set(OPERATORS_BY_TYPE["string_list"]) == {"contains", "in", "not_in", "starts_with", "exists"}
    assert set(OPERATORS_BY_TYPE["enum"]) == {"eq", "ne", "in", "not_in", "exists"}


def test_feed_source_key_is_free_text_so_rules_can_target_regional_sources():
    # RG-02e: feed.failed is emitted for every feed source (built-in intel feeds and Module 8 regional sources), so
    # the source key is a string field, not an enum of the built-in keys
    spec = FIELD_REGISTRY["feed.failed"]["feed.source_key"]
    assert spec.type == "string" and spec.enum is None
    for conditions in (
        leaf("feed.source_key", "eq", "uz_cert_news"),
        leaf("feed.source_key", "in", ["uz_cert_news", "kz_telegram_watch"]),
        leaf("feed.source_key", "starts_with", "uz_"),
        leaf("feed.source_key", "contains", "telegram"),
    ):
        assert validate_conditions("feed.failed", conditions) == []
    assert [e.type for e in validate_conditions("feed.failed", leaf("feed.source_key", "eq", "x" * 201))] == [
        "string_too_long"
    ]


@pytest.mark.parametrize("op", OPERATORS_BY_TYPE["enum"])
def test_rules_written_for_the_old_feed_enum_stay_valid(op):
    # every operator and value an enum-era rule could hold is still accepted, so stored rules keep validating
    assert set(OPERATORS_BY_TYPE["enum"]) <= set(OPERATORS_BY_TYPE["string"])
    for key in FEED_KEYS:
        value = None if op == "exists" else [key] if op in ("in", "not_in") else key
        assert validate_conditions("feed.failed", leaf("feed.source_key", op, value)) == [], (op, key)


def test_feed_failed_rules_match_regional_and_built_in_source_keys():
    regional = build_context("feed.failed", feed_failed_payload(source_key="uz_cert_news", consecutive_failures=3))
    built_in = build_context("feed.failed", feed_failed_payload(source_key="otx"))
    assert regional["feed.source_key"] == "uz_cert_news"
    assert evaluate(leaf("feed.source_key", "eq", "uz_cert_news"), regional)
    assert evaluate(leaf("feed.source_key", "starts_with", "uz_"), regional)
    assert not evaluate(leaf("feed.source_key", "starts_with", "uz_"), built_in)
    assert evaluate(leaf("feed.source_key", "in", ["OTX", "nvd"]), built_in)  # case-insensitive, as for enums
    assert evaluate(leaf("feed.source_key", "not_in", ["otx"]), regional)
    both = {"all": [leaf("feed.source_key", "eq", "uz_cert_news"), leaf("feed.consecutive_failures", "gte", 3)]}
    assert evaluate(both, regional) and not evaluate(both, built_in)


def test_schema_document_shape():
    doc = schema()
    assert {e["id"] for e in doc["event_types"]} == set(ALERT_EVENT_TYPES)
    assert all(e["label"] for e in doc["event_types"])
    cvss = next(f for f in doc["fields"]["vuln.asset_match"] if f["name"] == "cve.cvss")
    assert cvss == {"name": "cve.cvss", "type": "number", "label": cvss["label"]}
    env = next(f for f in doc["fields"]["vuln.asset_match"] if f["name"] == "asset.environment")
    assert env["enum"] == list(ENVIRONMENTS)
    assert doc["operators"]["boolean"] == ["eq", "ne", "exists"]


# --------------------------------------------------------------------------- evaluation


CTX = {
    "cve.cvss": 9.8,
    "cve.kev": True,
    "cve.vendor": ["paloaltonetworks"],
    "cve.cwe": ["CWE-20", "CWE-77"],
    "cve.id": "CVE-2024-3400",
    "cve.severity": "critical",
    "asset.criticality": 4,
    "asset.tags": [],
}


@pytest.mark.parametrize(
    ("cond", "expected"),
    [
        (leaf("cve.cvss", "eq", 9.8), True),
        (leaf("cve.cvss", "ne", 9.8), False),
        (leaf("cve.cvss", "gt", 9), True),
        (leaf("cve.cvss", "gte", 9.8), True),
        (leaf("cve.cvss", "lt", 9.8), False),
        (leaf("cve.cvss", "lte", 9.8), True),
        (leaf("cve.cvss", "in", [7.5, 9.8]), True),
        (leaf("cve.cvss", "not_in", [7.5, 9.8]), False),
        (leaf("asset.criticality", "eq", 4.0), True),
        (leaf("cve.kev", "eq", True), True),
        (leaf("cve.kev", "ne", True), False),
        (leaf("cve.id", "starts_with", "CVE-2024-"), True),
        (leaf("cve.id", "contains", "3400"), True),
        (leaf("cve.id", "eq", "cve-2024-3400"), True),  # string comparisons are case-insensitive
        (leaf("cve.id", "in", ["CVE-2023-4966", "CVE-2024-3400"]), True),
        (leaf("cve.vendor", "contains", "PaloAltoNetworks"), True),
        (leaf("cve.vendor", "contains", "palo"), False),  # list contains = element match, not substring
        (leaf("cve.cwe", "starts_with", "CWE-7"), True),
        (leaf("cve.cwe", "in", ["CWE-79", "CWE-77"]), True),
        (leaf("cve.cwe", "not_in", ["CWE-79", "CWE-77"]), False),
        (leaf("cve.severity", "in", ["high", "critical"]), True),
        (leaf("cve.severity", "ne", "critical"), False),
        (leaf("cve.cvss", "exists", True), True),
        (leaf("cve.cvss", "exists"), True),
        (leaf("cve.cvss", "exists", False), False),
        (leaf("asset.tags", "exists", True), False),  # an empty list does not "exist"
    ],
)
def test_leaf_operators(cond, expected):
    assert evaluate(cond, CTX) is expected


@pytest.mark.parametrize(
    ("op", "value", "expected"),
    [
        ("eq", 5, False),
        ("gt", 5, False),
        ("lt", 5, False),
        ("in", [5], False),
        ("ne", 5, True),
        ("not_in", [5], True),
        ("exists", True, False),
        ("exists", False, True),
    ],
)
def test_missing_values(op, value, expected):
    assert evaluate(leaf("ioc.confidence", op, value), {}) is expected


def test_groups():
    t, f = leaf("cve.kev", "eq", True), leaf("cve.kev", "eq", False)
    assert evaluate({"all": [t, t]}, CTX) is True
    assert evaluate({"all": [t, f]}, CTX) is False
    assert evaluate({"any": [f, t]}, CTX) is True
    assert evaluate({"any": [f, f]}, CTX) is False
    assert evaluate({"not": f}, CTX) is True
    assert evaluate({"not": {"any": [f, {"all": [t, {"not": f}]}]}}, CTX) is False


def test_empty_root_means_no_conditions():
    assert evaluate({}, {}) is True


def test_evaluation_never_coerces_types():
    assert evaluate(leaf("cve.cvss", "eq", 1), {"cve.cvss": True}) is False
    assert evaluate(leaf("cve.cvss", "gt", 1), {"cve.cvss": "9.8"}) is False
    assert evaluate(leaf("cve.kev", "eq", True), {"cve.kev": 1}) is False


def test_explain_lists_each_leaf_outcome():
    reasons = explain({"all": [leaf("cve.cvss", "gte", 9), leaf("cve.kev", "eq", False)]}, CTX)
    assert len(reasons) == 2
    assert reasons[0].startswith("cve.cvss gte 9") and "matched" in reasons[0] and "9.8" in reasons[0]
    assert reasons[1].startswith("cve.kev eq false") and "not matched" in reasons[1]
    assert explain({}, CTX) == ["no conditions: every event of this type matches"]


# --------------------------------------------------------------------------- validation


def errors(event_type, cond):
    return [(e.path, e.type) for e in validate_conditions(event_type, cond)]


def test_valid_conditions_have_no_errors():
    cond = {
        "all": [
            leaf("cve.kev", "eq", True),
            {"any": [leaf("cve.cvss", "gte", 9.0), {"not": leaf("asset.environment", "in", ["dev", "staging"])}]},
            leaf("asset.criticality", "exists"),
            leaf("cve.vendor", "contains", "citrix"),
        ]
    }
    assert validate_conditions("vuln.asset_match", cond) == []
    assert validate_conditions("exposure.detected", {}) == []


@pytest.mark.parametrize(
    ("cond", "expected"),
    [
        (leaf("cve.cvss", "gte", 9), [("$.field", "unknown_field")]),  # vuln field on an ioc event
        (leaf("ioc.confidence", "matches", 9), [("$.op", "unknown_operator")]),
        (leaf("ioc.confidence", "contains", "9"), [("$.op", "operator_not_allowed")]),
        (leaf("ioc.confidence", "gte", "50"), [("$.value", "type_mismatch")]),
        (leaf("ioc.confidence", "gte", True), [("$.value", "type_mismatch")]),
        (leaf("ioc.confidence", "gte", float("nan")), [("$.value", "type_mismatch")]),
        (leaf("ioc.confidence", "in", 50), [("$.value", "type_mismatch")]),
        (leaf("ioc.confidence", "in", [50, "x"]), [("$.value[1]", "type_mismatch")]),
        (leaf("ioc.confidence", "in", []), [("$.value", "empty_list")]),
        (leaf("ioc.confidence", "in", list(range(101))), [("$.value", "list_too_long")]),
        (leaf("ioc.tlp", "eq", "purple"), [("$.value", "invalid_enum_value")]),
        (leaf("ioc.tlp", "in", ["red", "purple"]), [("$.value[1]", "invalid_enum_value")]),
        (leaf("ioc.value", "contains", "x" * 201), [("$.value", "string_too_long")]),
        (leaf("ioc.value", "contains", ""), [("$.value", "string_too_short")]),
        (leaf("ioc.tags", "contains", 7), [("$.value", "type_mismatch")]),
        (leaf("ioc.confidence", "exists", "yes"), [("$.value", "type_mismatch")]),
        ({"field": "ioc.confidence", "op": "gte"}, [("$.value", "missing")]),
        ({"op": "gte", "value": 1}, [("$.field", "missing")]),
        ({"field": "ioc.confidence", "value": 1}, [("$.op", "missing")]),
        ({**leaf("ioc.confidence", "gte", 1), "extra": 1}, [("$.extra", "extra_forbidden")]),
        ({"all": []}, [("$.all", "empty_group")]),
        ({"any": leaf("ioc.confidence", "gte", 1)}, [("$.any", "type_mismatch")]),
        ({"not": [leaf("ioc.confidence", "gte", 1)]}, [("$.not", "type_mismatch")]),
        ({"all": [{}]}, [("$.all[0]", "empty_condition")]),
        ({"all": [leaf("ioc.confidence", "gte", 1)], "any": []}, [("$", "invalid_shape")]),
        ({"all": ["x"]}, [("$.all[0]", "type_mismatch")]),
        ([leaf("ioc.confidence", "gte", 1)], [("$", "type_mismatch")]),
        ({"field": 5, "op": "eq", "value": 1}, [("$.field", "type_mismatch")]),
    ],
)
def test_invalid_conditions_report_json_paths(cond, expected):
    assert errors("ioc.created", cond) == expected


def test_nested_error_paths():
    cond = {"all": [leaf("ioc.confidence", "gte", 1), {"any": [{"not": leaf("ioc.nope", "eq", 1)}]}]}
    assert errors("ioc.created", cond) == [("$.all[1].any[0].not.field", "unknown_field")]


def test_error_loc_is_a_tuple_of_path_parts():
    (err,) = validate_conditions("ioc.created", {"all": [leaf("ioc.nope", "eq", 1)]})
    assert err.loc == ("all", 0, "field")
    assert err.msg


def test_unknown_event_type():
    assert errors("ioc.updated", {}) == [("$", "unknown_event_type")]


def _nest(depth: int):
    node = leaf("ioc.confidence", "gte", 1)
    for _ in range(depth - 1):
        node = {"all": [node]}
    return node


def test_max_depth_is_five():
    assert MAX_DEPTH == 5
    assert validate_conditions("ioc.created", _nest(5)) == []
    assert ("$.all[0].all[0].all[0].all[0].all[0]", "max_depth") in errors("ioc.created", _nest(6))


def test_not_counts_towards_depth():
    node = leaf("ioc.confidence", "gte", 1)
    for _ in range(5):
        node = {"not": node}
    assert ("$.not.not.not.not.not", "max_depth") in errors("ioc.created", node)


def test_max_fifty_leaves():
    assert MAX_LEAVES == 50
    ok = {"any": [leaf("ioc.confidence", "gte", i) for i in range(50)]}
    assert validate_conditions("ioc.created", ok) == []
    too_many = {"any": [leaf("ioc.confidence", "gte", i) for i in range(51)]}
    assert errors("ioc.created", too_many) == [("$", "too_many_leaves")]


def test_long_string_items_in_lists():
    assert errors("ioc.created", leaf("ioc.tags", "in", ["ok", "y" * 201])) == [("$.value[1]", "string_too_long")]


# --------------------------------------------------------------------------- context


def test_build_context_for_vulnerability_asset_match():
    payload = {
        "cve_id": "CVE-2023-4966",
        "cvss_score": 9.4,
        "cvss_severity": "CRITICAL",
        "kev": True,
        "kev_ransomware": "Known",
        "cwe_ids": ["CWE-119"],
        "vendors": ["citrix"],
        "products": ["netscaler_application_delivery_controller", "netscaler_gateway"],
        "asset_id": "00000000-0000-0000-0000-000000000001",
        "match_type": "cpe",
    }
    asset = {"criticality": 5, "internet_facing": True, "environment": "prod", "type": "hostname", "tags": ["vpn"]}
    ctx = build_context("vuln.asset_match", payload, asset=asset, risk_score=100, severity="critical")
    assert ctx["cve.id"] == "CVE-2023-4966"
    assert ctx["cve.cvss"] == 9.4
    assert ctx["cve.severity"] == "critical"
    assert ctx["cve.kev"] is True
    assert ctx["cve.ransomware"] is True
    assert ctx["cve.cwe"] == ["CWE-119"]
    assert ctx["cve.vendor"] == ["citrix"]
    assert ctx["match.type"] == "cpe"
    assert ctx["asset.criticality"] == 5
    assert ctx["asset.internet_facing"] is True
    assert ctx["asset.tags"] == ["vpn"]
    assert (ctx["risk_score"], ctx["severity"]) == (100, "critical")
    assert set(ctx) <= set(FIELD_REGISTRY["vuln.asset_match"])


def test_build_context_drops_values_of_the_wrong_type():
    ctx = build_context("ioc.created", {"confidence": "high", "tags": "phishing", "type": "url", "tlp": "AMBER"})
    assert ctx.get("ioc.confidence") is None
    assert ctx["ioc.tags"] == []
    assert ctx["ioc.type"] == "url"
    assert ctx["ioc.tlp"] == "amber"


def test_build_context_for_exposure_never_includes_the_email():
    ctx = build_context(
        "exposure.detected",
        {"email_masked": "j***@example.com", "breach_name": "AlienStealerLogs", "is_stealer_log": True},
    )
    assert "j***@example.com" not in ctx.values()
    assert ctx["breach.is_stealer_log"] is True
