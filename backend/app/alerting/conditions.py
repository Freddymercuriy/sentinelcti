"""Rule condition DSL: a whitelisted field registry, strict validation and a pure evaluator (no ``eval``).

Shapes (docs/API.md "Rules")::

    {"all": [c, ...]}   {"any": [c, ...]}   {"not": c}   {"field": "cve.cvss", "op": "gte", "value": 9}

``{}`` at the root means "no conditions": every event of the rule's type matches.

Semantics
* Evaluation runs over a *flat* context dict (``build_context``) mapping field names to values.
* String, enum and string-list comparisons are case-insensitive. ``contains`` is a substring test on
  strings and an element test on string lists; list ``in``/``not_in``/``starts_with`` test any element.
* ``exists`` (value ``true``, the default, or ``false``) is true when the field is present: not null,
  not an empty string, not an empty list.
* A missing field makes every operator false except ``ne``/``not_in`` (true) and ``exists: false``.
* Values are never coerced at evaluation time: ``true`` does not equal ``1`` and ``"9.8"`` is not a number.

Validation collects every error with a location (``loc`` tuple, ``path`` JSON path such as ``$.all[0].value``)
and rejects unknown fields or operators, type mismatches, empty groups, nesting deeper than ``MAX_DEPTH``,
more than ``MAX_LEAVES`` leaves, strings over ``MAX_STRING_LENGTH`` and lists over ``MAX_LIST_ITEMS``.
Error messages never echo the submitted input.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal

from app.models.alerting import ALERT_EVENT_TYPES, SEVERITIES
from app.models.foundation import ASSET_TYPES, ENVIRONMENTS
from app.models.intel import IOC_TYPES, MATCH_TYPES, TLP_LEVELS
from app.models.regional import COUNTRIES, ITEM_CATEGORIES

FieldType = Literal["number", "string", "boolean", "string_list", "enum"]

OPERATORS = ("eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains", "starts_with", "exists")
OPERATORS_BY_TYPE: dict[str, tuple[str, ...]] = {
    "number": ("eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "exists"),
    "string": ("eq", "ne", "in", "not_in", "contains", "starts_with", "exists"),
    "boolean": ("eq", "ne", "exists"),
    "string_list": ("contains", "in", "not_in", "starts_with", "exists"),
    "enum": ("eq", "ne", "in", "not_in", "exists"),
}
GROUP_KEYS = ("all", "any", "not")
LEAF_KEYS = frozenset({"field", "op", "value"})
MAX_DEPTH = 5
MAX_LEAVES = 50
MAX_STRING_LENGTH = 200
MAX_LIST_ITEMS = 100
CVSS_SEVERITIES = ("none", "low", "medium", "high", "critical")
# Event types whose payload carries an ``asset_id`` (asset.* fields, asset-weighted risk).
ASSET_EVENT_TYPES = frozenset({"ioc.asset_match", "vuln.asset_match", "exposure.detected", "regional.asset_match"})

EVENT_TYPE_LABELS: dict[str, str] = {
    "ioc.created": "New indicator ingested",
    "ioc.asset_match": "Indicator matches an organization asset",
    "vuln.created": "New vulnerability published",
    "vuln.kev_added": "Vulnerability added to the CISA KEV catalog",
    "vuln.asset_match": "Vulnerability affects an organization asset",
    "exposure.detected": "Credential exposure detected",
    "feed.failed": "Feed run failed",
    "regional.asset_match": "Regional threat report mentions an organization asset",
}

Sources = Mapping[str, Mapping[str, Any]]


@dataclass(frozen=True)
class FieldSpec:
    name: str
    type: FieldType
    label: str
    enum: tuple[str, ...] | None = None
    getter: Callable[[Sources], Any] | None = field(default=None, compare=False, repr=False)

    def describe(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "type": self.type, "label": self.label}
        if self.enum is not None:
            out["enum"] = list(self.enum)
        return out


def _from(source: str, key: str) -> Callable[[Sources], Any]:
    return lambda s: s[source].get(key)


def _ransomware_known(s: Sources) -> bool:
    value = s["payload"].get("kev_ransomware")
    return isinstance(value, str) and value.strip().lower() == "known"


def _p(name: str, type_: FieldType, label: str, key: str, enum: tuple[str, ...] | None = None) -> FieldSpec:
    return FieldSpec(name, type_, label, enum, _from("payload", key))


IOC_FIELDS = (
    _p("ioc.type", "enum", "Indicator type", "type", IOC_TYPES),
    _p("ioc.value", "string", "Indicator value", "value"),
    _p("ioc.confidence", "number", "Confidence (0-100)", "confidence"),
    _p("ioc.sources", "string_list", "Reporting feeds", "sources"),
    _p("ioc.tags", "string_list", "Tags", "tags"),
    _p("ioc.threat_types", "string_list", "Threat types", "threat_types"),
    _p("ioc.malware_families", "string_list", "Malware families", "malware_families"),
    _p("ioc.tlp", "enum", "TLP", "tlp", TLP_LEVELS),
    _p("ioc.attack_techniques", "string_list", "ATT&CK techniques", "attack_techniques"),
)
VULN_FIELDS = (
    _p("cve.id", "string", "CVE id", "cve_id"),
    _p("cve.cvss", "number", "CVSS base score (0-10)", "cvss_score"),
    _p("cve.severity", "enum", "CVSS severity", "cvss_severity", CVSS_SEVERITIES),
    _p("cve.kev", "boolean", "Listed in CISA KEV", "kev"),
    FieldSpec("cve.ransomware", "boolean", "Known ransomware campaign use (KEV)", None, _ransomware_known),
    _p("cve.vendor", "string_list", "Vendors", "vendors"),
    _p("cve.product", "string_list", "Products", "products"),
    _p("cve.cwe", "string_list", "CWE ids", "cwe_ids"),
)
KEV_FIELDS = (_p("cve.kev_name", "string", "KEV vulnerability name", "kev_name"),)
VULN_MATCH_FIELDS = (_p("match.type", "enum", "Asset match type", "match_type", MATCH_TYPES),)
EXPOSURE_FIELDS = (
    _p("breach.name", "string", "Breach name", "breach_name"),
    _p("breach.data_classes", "string_list", "Compromised data classes", "data_classes"),
    _p("breach.is_sensitive", "boolean", "Sensitive breach", "is_sensitive"),
    _p("breach.is_verified", "boolean", "Verified breach", "is_verified"),
    _p("breach.is_stealer_log", "boolean", "Stealer-log breach", "is_stealer_log"),
    _p("breach.added_days_ago", "number", "Days since the breach was added", "breach_added_days_ago"),
)
# feed.failed comes from every feed source: the built-in intel feeds and the Module 8 regional sources, whose keys
# admins choose. The key is therefore free text (eq/in/starts_with/contains, case-insensitive) rather than an enum of
# the built-in keys; every enum-era rule stays valid (the string operators include the enum ones).
FEED_FIELDS = (
    _p("feed.source_key", "string", "Feed source key", "source_key"),
    _p("feed.consecutive_failures", "number", "Consecutive failures", "consecutive_failures"),
    _p("feed.error", "string", "Last error", "error"),
)
REGIONAL_FIELDS = (
    _p("regional.category", "enum", "Incident category", "category", ITEM_CATEGORIES),
    _p("regional.severity", "enum", "Incident severity", "severity", SEVERITIES),
    _p("regional.countries", "string_list", f"Countries ({', '.join(COUNTRIES)})", "countries"),
    _p("regional.is_claim", "boolean", "Unconfirmed attacker claim", "is_claim"),
    _p("regional.confidence", "number", "Incident confidence (0-100)", "confidence"),
    _p("regional.matched", "string", "Matched asset text", "matched"),
    _p("regional.source_key", "string", "Reporting source", "source_key"),
)
ASSET_FIELDS = (
    FieldSpec("asset.criticality", "number", "Asset criticality (1-5)", None, _from("asset", "criticality")),
    FieldSpec("asset.internet_facing", "boolean", "Internet-facing asset", None, _from("asset", "internet_facing")),
    FieldSpec("asset.environment", "enum", "Asset environment", ENVIRONMENTS, _from("asset", "environment")),
    FieldSpec("asset.type", "enum", "Asset type", ASSET_TYPES, _from("asset", "type")),
    FieldSpec("asset.tags", "string_list", "Asset tags", None, _from("asset", "tags")),
)
RISK_FIELDS = (
    FieldSpec("risk_score", "number", "Risk score (0-100)", None, _from("risk", "risk_score")),
    FieldSpec("severity", "enum", "Severity", SEVERITIES, _from("risk", "severity")),
)


def _index(*groups: tuple[FieldSpec, ...]) -> dict[str, FieldSpec]:
    return {spec.name: spec for group in groups for spec in group}


FIELD_REGISTRY: dict[str, dict[str, FieldSpec]] = {
    "ioc.created": _index(IOC_FIELDS, RISK_FIELDS),
    "ioc.asset_match": _index(IOC_FIELDS, ASSET_FIELDS, RISK_FIELDS),
    "vuln.created": _index(VULN_FIELDS, RISK_FIELDS),
    "vuln.kev_added": _index(VULN_FIELDS, KEV_FIELDS, RISK_FIELDS),
    "vuln.asset_match": _index(VULN_FIELDS, VULN_MATCH_FIELDS, ASSET_FIELDS, RISK_FIELDS),
    "exposure.detected": _index(EXPOSURE_FIELDS, ASSET_FIELDS, RISK_FIELDS),
    "feed.failed": _index(FEED_FIELDS, RISK_FIELDS),
    "regional.asset_match": _index(REGIONAL_FIELDS, ASSET_FIELDS, RISK_FIELDS),
}
assert set(FIELD_REGISTRY) == set(ALERT_EVENT_TYPES)


def schema() -> dict[str, Any]:
    """The ``GET /rules/schema`` document."""
    return {
        "event_types": [{"id": et, "label": EVENT_TYPE_LABELS[et]} for et in ALERT_EVENT_TYPES],
        "fields": {et: [spec.describe() for spec in FIELD_REGISTRY[et].values()] for et in ALERT_EVENT_TYPES},
        "operators": {t: list(ops) for t, ops in OPERATORS_BY_TYPE.items()},
    }


# --------------------------------------------------------------------------- context


def is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def as_number(value: Any) -> float | int | None:
    """Lenient numeric read of a payload value (Decimal and numeric strings arrive from JSON-ified payloads)."""
    if is_number(value):
        return value
    if isinstance(value, (Decimal, str)) and not isinstance(value, bool):
        try:
            number = float(value)
        except (ValueError, ArithmeticError):
            return None
        return number if math.isfinite(number) else None
    return None


def _normalize(spec: FieldSpec, raw: Any) -> Any:
    if spec.type == "number":
        return as_number(raw)
    if spec.type == "boolean":
        return raw if isinstance(raw, bool) else None
    if spec.type == "string":
        return raw if isinstance(raw, str) else None
    if spec.type == "enum":
        return raw.strip().lower() if isinstance(raw, str) else None
    if isinstance(raw, (list, tuple)):
        return [v for v in raw if isinstance(v, str)]
    return []


def build_context(
    event_type: str,
    payload: Mapping[str, Any] | None,
    *,
    asset: Mapping[str, Any] | None = None,
    risk_score: int | None = None,
    severity: str | None = None,
) -> dict[str, Any]:
    """Flatten an event payload (+ asset snapshot + computed risk) into ``{field name: value}``."""
    fields = FIELD_REGISTRY.get(event_type)
    if fields is None:
        raise ValueError("unknown event type")
    sources: dict[str, Mapping[str, Any]] = {
        "payload": payload if isinstance(payload, Mapping) else {},
        "asset": asset or {},
        "risk": {"risk_score": risk_score, "severity": severity},
    }
    context: dict[str, Any] = {}
    for spec in fields.values():
        assert spec.getter is not None
        value = _normalize(spec, spec.getter(sources))
        if value is not None:
            context[spec.name] = value
    return context


# --------------------------------------------------------------------------- evaluation


def _equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    if is_number(a) and is_number(b):
        return bool(a == b)
    if isinstance(a, str) and isinstance(b, str):
        return a.casefold() == b.casefold()
    return False


def _present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, (str, list, tuple)):
        return len(value) > 0
    return True


def _compare(op: str, actual: Any, expected: Any) -> bool:
    if not (is_number(actual) and is_number(expected)):
        return False
    if op == "gt":
        return bool(actual > expected)
    if op == "gte":
        return bool(actual >= expected)
    if op == "lt":
        return bool(actual < expected)
    return bool(actual <= expected)


def _leaf_matches(node: Mapping[str, Any], context: Mapping[str, Any]) -> bool:
    op = node["op"]
    expected = node.get("value", True)
    actual = context.get(node["field"])
    if op == "exists":
        return _present(actual) is bool(expected)
    if actual is None:
        return op in ("ne", "not_in")
    items = list(actual) if isinstance(actual, (list, tuple)) else None
    if op == "eq":
        return items is None and _equal(actual, expected)
    if op == "ne":
        return not (items is None and _equal(actual, expected))
    if op in ("gt", "gte", "lt", "lte"):
        return _compare(op, actual, expected)
    if op in ("in", "not_in"):
        options = expected if isinstance(expected, list) else []
        candidates = items if items is not None else [actual]
        hit = any(_equal(c, o) for c in candidates for o in options)
        return hit if op == "in" else not hit
    if op == "contains":
        if not isinstance(expected, str):
            return False
        if items is not None:
            return any(_equal(c, expected) for c in items)
        return isinstance(actual, str) and expected.casefold() in actual.casefold()
    if op == "starts_with":
        if not isinstance(expected, str):
            return False
        candidates = items if items is not None else [actual]
        return any(isinstance(c, str) and c.casefold().startswith(expected.casefold()) for c in candidates)
    raise ValueError("unknown operator")


def evaluate(conditions: Mapping[str, Any], context: Mapping[str, Any]) -> bool:
    """Pure evaluation of a (validated) condition tree against a flat context."""
    if not conditions:
        return True
    if "all" in conditions:
        return all(evaluate(c, context) for c in conditions["all"])
    if "any" in conditions:
        return any(evaluate(c, context) for c in conditions["any"])
    if "not" in conditions:
        return not evaluate(conditions["not"], context)
    return _leaf_matches(conditions, context)


def _fmt(value: Any) -> str:
    if value is None:
        return "missing"
    return json.dumps(value, default=str)


def explain(conditions: Mapping[str, Any], context: Mapping[str, Any]) -> list[str]:
    """Human-readable outcome of every leaf, depth-first (used by ``POST /rules/test``)."""
    if not conditions:
        return ["no conditions: every event of this type matches"]
    reasons: list[str] = []

    def walk(node: Mapping[str, Any]) -> None:
        for key in ("all", "any"):
            if key in node:
                for child in node[key]:
                    walk(child)
                return
        if "not" in node:
            walk(node["not"])
            return
        outcome = "matched" if _leaf_matches(node, context) else "not matched"
        reasons.append(
            f"{node['field']} {node['op']} {_fmt(node.get('value', True))}: {outcome} "
            f"(actual: {_fmt(context.get(node['field']))})"
        )

    walk(conditions)
    return reasons


# --------------------------------------------------------------------------- validation


Loc = tuple[str | int, ...]


@dataclass(frozen=True)
class ConditionError:
    loc: Loc
    msg: str
    type: str

    @property
    def path(self) -> str:
        return "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in self.loc)

    def as_detail(self, prefix: tuple[str, ...] = ()) -> dict[str, Any]:
        """The ``{loc, msg, type}`` shape of the API's 422 ``details`` (plus the JSON path)."""
        return {"loc": [*prefix, *(str(p) for p in self.loc)], "msg": self.msg, "type": self.type, "path": self.path}


class _Validator:
    def __init__(self, fields: Mapping[str, FieldSpec]) -> None:
        self.fields = fields
        self.errors: list[ConditionError] = []
        self.leaves = 0

    def error(self, loc: Loc, msg: str, kind: str) -> None:
        self.errors.append(ConditionError(loc, msg, kind))

    def node(self, node: Any, loc: Loc, depth: int) -> None:
        if not isinstance(node, dict):
            self.error(loc, "a condition must be an object", "type_mismatch")
            return
        if depth > MAX_DEPTH:
            self.error(loc, f"conditions may be nested at most {MAX_DEPTH} levels deep", "max_depth")
            return
        if not node:
            self.error(loc, "a nested condition must not be empty", "empty_condition")
            return
        groups = [k for k in GROUP_KEYS if k in node]
        if not groups:
            self.leaf(node, loc)
            return
        if len(node) != 1:
            self.error(loc, "a condition is exactly one of all, any, not or a field comparison", "invalid_shape")
            return
        key = groups[0]
        child = node[key]
        if key == "not":
            if not isinstance(child, dict):
                self.error((*loc, key), "'not' takes a single condition object", "type_mismatch")
                return
            self.node(child, (*loc, key), depth + 1)
            return
        if not isinstance(child, list):
            self.error((*loc, key), f"'{key}' takes a list of conditions", "type_mismatch")
            return
        if not child:
            self.error((*loc, key), "condition groups must not be empty", "empty_group")
            return
        for i, item in enumerate(child):
            self.node(item, (*loc, key, i), depth + 1)

    def leaf(self, node: dict[str, Any], loc: Loc) -> None:
        self.leaves += 1
        for key in sorted(set(node) - LEAF_KEYS, key=str):
            self.error((*loc, str(key)), "unknown key", "extra_forbidden")
        spec: FieldSpec | None = None
        if "field" not in node:
            self.error((*loc, "field"), "field is required", "missing")
        elif not isinstance(node["field"], str):
            self.error((*loc, "field"), "field must be a string", "type_mismatch")
        else:
            spec = self.fields.get(node["field"])
            if spec is None:
                self.error((*loc, "field"), "unknown field for this event type", "unknown_field")
        op = node.get("op")
        if "op" not in node:
            self.error((*loc, "op"), "op is required", "missing")
            return
        if not isinstance(op, str) or op not in OPERATORS:
            self.error((*loc, "op"), "unknown operator", "unknown_operator")
            return
        if spec is None:
            return
        if op not in OPERATORS_BY_TYPE[spec.type]:
            self.error((*loc, "op"), f"operator not allowed for {spec.type} fields", "operator_not_allowed")
            return
        self.value(spec, op, node, (*loc, "value"))

    def value(self, spec: FieldSpec, op: str, node: dict[str, Any], loc: Loc) -> None:
        if op == "exists":
            if "value" in node and not isinstance(node["value"], bool):
                self.error(loc, "exists takes true or false", "type_mismatch")
            return
        if "value" not in node:
            self.error(loc, "value is required", "missing")
            return
        value = node["value"]
        if op not in ("in", "not_in"):
            self.scalar(spec, op, value, loc)
            return
        if not isinstance(value, list):
            self.error(loc, "expected a list", "type_mismatch")
        elif not value:
            self.error(loc, "the list must not be empty", "empty_list")
        elif len(value) > MAX_LIST_ITEMS:
            self.error(loc, f"lists hold at most {MAX_LIST_ITEMS} items", "list_too_long")
        else:
            for i, item in enumerate(value):
                self.scalar(spec, op, item, (*loc, i))

    def scalar(self, spec: FieldSpec, op: str, value: Any, loc: Loc) -> None:
        if spec.type == "number":
            if not is_number(value):
                self.error(loc, "expected a finite number", "type_mismatch")
        elif spec.type == "boolean":
            if not isinstance(value, bool):
                self.error(loc, "expected true or false", "type_mismatch")
        elif not isinstance(value, str):
            self.error(loc, "expected a string", "type_mismatch")
        elif spec.type == "enum":
            if spec.enum is None or value not in spec.enum:
                self.error(loc, "value is not one of the allowed values", "invalid_enum_value")
        elif len(value) > MAX_STRING_LENGTH:
            self.error(loc, f"strings hold at most {MAX_STRING_LENGTH} characters", "string_too_long")
        elif op in ("contains", "starts_with") and not value:
            self.error(loc, "the value must not be empty", "string_too_short")


def validate_conditions(event_type: str, conditions: Any) -> list[ConditionError]:
    """Every problem in ``conditions`` for a rule on ``event_type``; an empty list means valid."""
    fields = FIELD_REGISTRY.get(event_type)
    if fields is None:
        return [ConditionError((), "unknown event type", "unknown_event_type")]
    if not isinstance(conditions, dict):
        return [ConditionError((), "conditions must be an object", "type_mismatch")]
    if not conditions:
        return []
    validator = _Validator(fields)
    validator.node(conditions, (), 1)
    if validator.leaves > MAX_LEAVES:
        validator.error((), f"a rule holds at most {MAX_LEAVES} conditions", "too_many_leaves")
    return validator.errors
