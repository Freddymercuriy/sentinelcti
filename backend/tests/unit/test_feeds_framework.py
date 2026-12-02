"""Feed framework generalization: source key pattern, connector keys, 64-bit lock keys, report batches."""

import datetime as dt
import string

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import TypeAdapter, ValidationError

from app.feeds import base
from app.feeds.locks import lock_key
from app.intel.schemas import FeedKey
from app.models.intel import CONNECTOR_KEYS, FEED_KEYS, FEED_MODULES, is_valid_source_key

REGIONAL_CONNECTORS = ("rss", "html", "gdelt", "ransomwarelive", "telegram_web", "telegram_mtproto", "onion")


def test_connector_keys_are_the_built_in_feeds_plus_the_regional_connectors():
    assert CONNECTOR_KEYS == FEED_KEYS + REGIONAL_CONNECTORS
    assert FEED_MODULES == ("intel", "regional")


@pytest.mark.parametrize(
    "key",
    ["nvd", "cisa_kev", "uzcert_rss", "24kg", "a", "x" * 48, "kun_uz_ru", "0day"],
)
def test_valid_source_keys(key):
    assert is_valid_source_key(key)
    assert TypeAdapter(FeedKey).validate_python(key) == key


@pytest.mark.parametrize(
    "key",
    ["", "_leading", "Upper", "with-dash", "with space", "dot.ted", "x" * 49, "ключ", "uz\n", "a/b"],
)
def test_invalid_source_keys(key):
    assert not is_valid_source_key(key)
    with pytest.raises(ValidationError):
        TypeAdapter(FeedKey).validate_python(key)


def test_lock_keys_are_stable_signed_int8_values():
    assert lock_key("nvd") == lock_key("nvd")
    assert lock_key("nvd") != lock_key("cisa_kev")
    for key in FEED_KEYS:
        assert -(2**63) <= lock_key(key) < 2**63


def test_many_source_keys_never_share_a_lock():
    alphabet = string.ascii_lowercase + string.digits
    keys = {f"{a}{b}{c}_src" for a in alphabet for b in alphabet for c in alphabet[:10]}
    keys |= set(FEED_KEYS) | {f"telegram_channel_{i}" for i in range(5000)}
    assert len({lock_key(k) for k in keys}) == len(keys)


@settings(max_examples=200, deadline=None)
@given(st.from_regex(r"[a-z0-9][a-z0-9_]{0,47}", fullmatch=True))
def test_every_valid_key_maps_to_an_int8_lock(key):
    assert -(2**63) <= lock_key(key) < 2**63


def test_report_observations_travel_in_batches():
    when = dt.datetime(2026, 12, 1, 8, 0, tzinfo=dt.UTC)
    report = base.ReportObservation(
        external_id="guid-1",
        url="https://news.example/a",
        title="Title",
        text="Body",
        published_at=when,
    )
    assert (report.language, report.media, report.extra) == (None, [], {})
    batch = base.Batch(reports=[report])
    assert batch.fetched_count == 1
    assert (
        base.Batch(
            indicators=[base.IndicatorObservation(type="domain", value="a.example")], reports=[report]
        ).fetched_count
        == 2
    )
    assert base.SINK_ORDER == ("indicator", "vulnerability", "report")


def test_feed_context_carries_the_source_config():
    ctx = base.FeedContext(
        source_key="uzcert_rss",
        cursor={},
        api_key=None,
        config={},
        client=None,  # type: ignore[arg-type]
        now=dt.datetime.now(dt.UTC),
        default_confidence=50,
    )
    assert ctx.source_config == {}
    ctx = base.FeedContext(
        source_key="uzcert_rss",
        cursor={},
        api_key=None,
        config={},
        client=None,  # type: ignore[arg-type]
        now=dt.datetime.now(dt.UTC),
        default_confidence=50,
        source_config={"url": "https://uzcert.example/feed/"},
    )
    assert ctx.source_config == {"url": "https://uzcert.example/feed/"}


def test_report_sinks_register_like_the_others(monkeypatch):
    monkeypatch.setattr(base, "SINKS", {})

    @base.register_sink("report")
    async def sink(ctx, items):
        return base.SinkCounts(created=len(items))

    assert base.SINKS == {"report": sink}
