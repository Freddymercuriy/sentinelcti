"""Property-based tests for the condition DSL (hypothesis): generated rules validate and obey boolean laws."""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.alerting.conditions import (
    FIELD_REGISTRY,
    MAX_DEPTH,
    OPERATORS_BY_TYPE,
    FieldSpec,
    build_context,
    evaluate,
    validate_conditions,
)

EVENT_TYPE = "vuln.asset_match"
FIELDS = list(FIELD_REGISTRY[EVENT_TYPE].values())
WORDS = st.text(alphabet="abcxyz-:.", min_size=1, max_size=6)
NUMBERS = st.one_of(st.integers(-5, 105), st.floats(0, 10, allow_nan=False, allow_infinity=False))


def scalar_for(spec: FieldSpec):
    if spec.type == "number":
        return NUMBERS
    if spec.type == "boolean":
        return st.booleans()
    if spec.type == "enum":
        return st.sampled_from(spec.enum or ())
    return WORDS


@st.composite
def leaves(draw):
    spec = draw(st.sampled_from(FIELDS))
    op = draw(st.sampled_from(OPERATORS_BY_TYPE[spec.type]))
    if op == "exists":
        return {"field": spec.name, "op": op, "value": draw(st.booleans())}
    if op in ("in", "not_in"):
        return {"field": spec.name, "op": op, "value": draw(st.lists(scalar_for(spec), min_size=1, max_size=4))}
    return {"field": spec.name, "op": op, "value": draw(scalar_for(spec))}


def _extend(children):
    return st.one_of(
        st.builds(lambda cs: {"all": cs}, st.lists(children, min_size=1, max_size=3)),
        st.builds(lambda cs: {"any": cs}, st.lists(children, min_size=1, max_size=3)),
        st.builds(lambda c: {"not": c}, children),
    )


conditions = st.recursive(leaves(), _extend, max_leaves=12)


def _depth(node) -> int:
    if "not" in node:
        return 1 + _depth(node["not"])
    for key in ("all", "any"):
        if key in node:
            return 1 + max(_depth(c) for c in node[key])
    return 1


@st.composite
def contexts(draw):
    ctx = {}
    for spec in FIELDS:
        if draw(st.booleans()):
            continue  # field missing from the event
        if spec.type == "string_list":
            ctx[spec.name] = draw(st.lists(WORDS, max_size=3))
        else:
            ctx[spec.name] = draw(scalar_for(spec))
    return ctx


PROPS = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@PROPS
@given(conditions)
def test_generated_conditions_validate_when_within_limits(cond):
    errors = validate_conditions(EVENT_TYPE, cond)
    if _depth(cond) <= MAX_DEPTH:
        assert errors == []
    else:
        assert {e.type for e in errors} == {"max_depth"}


@PROPS
@given(conditions, contexts())
def test_double_negation_is_identity(cond, ctx):
    assert evaluate({"not": {"not": cond}}, ctx) == evaluate(cond, ctx)


@PROPS
@given(conditions, contexts())
def test_single_member_groups_are_identity(cond, ctx):
    assert evaluate({"any": [cond]}, ctx) == evaluate(cond, ctx)
    assert evaluate({"all": [cond]}, ctx) == evaluate(cond, ctx)


@PROPS
@given(conditions, conditions, contexts())
def test_de_morgan(a, b, ctx):
    assert evaluate({"not": {"all": [a, b]}}, ctx) == evaluate({"any": [{"not": a}, {"not": b}]}, ctx)
    assert evaluate({"not": {"any": [a, b]}}, ctx) == evaluate({"all": [{"not": a}, {"not": b}]}, ctx)


@PROPS
@given(conditions, contexts())
def test_evaluation_is_pure_and_total(cond, ctx):
    snapshot = repr((cond, ctx))
    result = evaluate(cond, ctx)
    assert isinstance(result, bool)
    assert evaluate(cond, ctx) is result
    assert repr((cond, ctx)) == snapshot


@PROPS
@given(
    st.dictionaries(
        st.text(max_size=20),
        st.one_of(st.none(), st.integers(), st.text(), st.booleans(), st.lists(st.text(max_size=5), max_size=3)),
        max_size=12,
    )
)
def test_build_context_never_fails_on_arbitrary_payloads(payload):
    ctx = build_context(EVENT_TYPE, payload)
    assert set(ctx) <= set(FIELD_REGISTRY[EVENT_TYPE])


def test_numeric_strings_from_decimal_payloads_become_numbers():
    ctx = build_context("vuln.created", {"cvss_score": "9.8", "kev": True})
    assert ctx["cve.cvss"] == 9.8
    assert build_context("vuln.created", {"cvss_score": "NaN"}).get("cve.cvss") is None
