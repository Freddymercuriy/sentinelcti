"""Publication policy (pure functions): the full reliability x claim x independent-sources matrix, the source rules
(registry policy, settings matrix, Telegram cap, ransomware.live and onion lock), the victim-naming rule and which
stored summary a post may carry."""

from __future__ import annotations

import itertools

import pytest

from app.models.regional import DEFAULT_PUBLICATION_POLICY_BY_RELIABILITY
from app.regional.publish import policy
from app.regional.publish.policy import SourceFacts

PERMISSIVE = dict.fromkeys("ABCDEF", "auto")
DEFAULTS = dict(DEFAULT_PUBLICATION_POLICY_BY_RELIABILITY)

EXPECTED_MATRIX = {
    # grade, claim, independent >= 2 -> decision
    ("A", False, True): "auto",
    ("A", False, False): "auto",
    ("B", False, False): "auto",
    ("C", False, True): "auto",
    ("C", False, False): "auto_labeled",
    ("D", False, True): "auto",
    ("D", False, False): "auto_labeled",
    ("E", False, True): "auto_labeled",
    ("E", False, False): "review",
    ("F", False, True): "auto_labeled",
    ("F", False, False): "review",
    ("A", True, True): "auto_labeled",
    ("A", True, False): "review",
    ("B", True, True): "auto_labeled",
    ("C", True, True): "auto_labeled",
    ("C", True, False): "review",
    ("D", True, False): "review",
    ("E", True, True): "review",
    ("F", True, False): "review",
}


@pytest.mark.parametrize(
    ("grade", "claim", "corroborated"), list(itertools.product("ABCDEF", (False, True), (False, True)))
)
def test_matrix_covers_every_cell(grade, claim, corroborated):
    decision = policy.matrix_decision(grade, claim, 2 if corroborated else 1)
    assert decision in ("auto", "auto_labeled", "review")
    if (grade, claim, corroborated) in EXPECTED_MATRIX:
        assert decision == EXPECTED_MATRIX[(grade, claim, corroborated)]
    # a claim is never more permissive than the same facts without a claim
    assert policy._RANK[decision] >= policy._RANK[policy.matrix_decision(grade, False, 2 if corroborated else 1)]
    # corroboration never makes it more restrictive
    assert (
        policy._RANK[policy.matrix_decision(grade, claim, 2)] <= policy._RANK[policy.matrix_decision(grade, claim, 1)]
    )


def test_matrix_table_is_complete():
    assert set(policy.MATRIX) == set(itertools.product(("AB", "CD", "EF"), (False, True), (False, True)))
    assert policy.matrix_decision(None, False, 5) == policy.matrix_decision("F", False, 5)


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ([], "auto"),
        (["auto", "auto_labeled"], "auto_labeled"),
        (["auto", "review", "auto_labeled"], "review"),
        (["review", "never"], "never"),
        (["auto", "bogus"], "never"),
    ],
)
def test_most_restrictive_wins(values, expected):
    assert policy.most_restrictive(values) == expected


def _src(key="news", connector="rss", grade="A", pol="auto"):
    return SourceFacts(key=key, connector=connector, reliability=grade, publication_policy=pol)


def test_source_policy_and_settings_matrix_restrict_the_matrix():
    assert policy.decide([_src()], is_claim=False, independent_sources=1, by_reliability=PERMISSIVE) == "auto"
    # registry policy of one source
    assert policy.decide([_src(pol="review")], is_claim=False, independent_sources=1, by_reliability=PERMISSIVE) == (
        "review"
    )
    # settings matrix for that source's grade
    strict = PERMISSIVE | {"A": "auto_labeled"}
    assert policy.decide([_src()], is_claim=False, independent_sources=1, by_reliability=strict) == "auto_labeled"
    # one weak source among strong ones: the most restrictive wins
    sources = [_src(), _src(key="blog", grade="E", pol="review")]
    assert policy.decide(sources, is_claim=False, independent_sources=2, by_reliability=DEFAULTS) == "review"


@pytest.mark.parametrize("connector", ["telegram_web", "telegram_mtproto"])
@pytest.mark.parametrize(("grade", "claim", "independent"), [("A", False, 1), ("A", False, 3), ("C", False, 2)])
def test_telegram_sources_are_never_auto(connector, grade, claim, independent):
    sources = [_src(), _src(key="tg", connector=connector, grade=grade, pol="auto")]
    decision = policy.decide(sources, is_claim=claim, independent_sources=independent, by_reliability=PERMISSIVE)
    assert decision == "review"


@pytest.mark.parametrize("connector", ["ransomwarelive", "onion"])
def test_ransomwarelive_and_onion_sources_lock_the_incident(connector):
    sources = [_src(), _src(key="rl", connector=connector, grade="A", pol="auto")]
    assert policy.decide(sources, is_claim=False, independent_sources=2, by_reliability=PERMISSIVE) == "never"


def test_incident_without_registry_sources_needs_review():
    assert policy.decide([], is_claim=False, independent_sources=1, by_reliability=PERMISSIVE) == "review"
    no_profile = SourceFacts(key="x", connector="rss", reliability="A", publication_policy=None)
    assert policy.decide([no_profile], is_claim=False, independent_sources=1, by_reliability=PERMISSIVE) == "review"


@pytest.mark.parametrize(
    ("disclosure", "grades", "families", "expected"),
    [
        ("sector_only", ["A"], 3, False),
        ("named", ["A"], 1, True),
        ("named", ["B", "E"], 1, True),
        ("named", ["C"], 1, False),
        ("named", ["C", "E"], 2, True),
        ("named", ["E"], 1, False),
    ],
)
def test_victim_is_named_only_with_named_disclosure_and_strong_evidence(disclosure, grades, families, expected):
    assert (
        policy.victim_may_be_named(victim_disclosure=disclosure, grades=grades, independent_families=families)
        is expected
    )


@pytest.mark.parametrize(
    ("source", "approved", "opt_in", "expected"),
    [
        ("analyst", False, False, True),  # a person wrote it
        ("llm", False, False, False),  # unreviewed: the template, by default
        ("llm", True, False, True),  # an analyst approved the publication
        ("llm", False, True, True),  # the admin opt-in
        ("template", True, True, False),  # rebuilt from the structured fields
        (None, True, True, False),
        ("unknown", True, True, False),
    ],
)
def test_llm_summaries_need_a_review_or_the_opt_in(source, approved, opt_in, expected):
    assert policy.use_stored_summary(source, approved=approved, auto_llm_summary=opt_in) is expected
