"""Feed health status shown on the dashboard (docs/API.md: ok|failing|disabled|missing_key|never_run)."""

from __future__ import annotations

import datetime as dt

import pytest

from app.alerting.dashboard import feed_status

HEALTHY = {
    "enabled": True,
    "requires_key": False,
    "has_key": False,
    "last_run_at": dt.datetime(2026, 11, 26, 9, 0, tzinfo=dt.UTC),
    "consecutive_failures": 0,
}


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, "ok"),
        ({"requires_key": True, "has_key": True}, "ok"),
        ({"consecutive_failures": 1}, "failing"),
        ({"last_run_at": None}, "never_run"),
        ({"requires_key": True}, "missing_key"),
        ({"requires_key": True, "last_run_at": None}, "missing_key"),
        ({"requires_key": True, "consecutive_failures": 4}, "missing_key"),
        ({"enabled": False}, "disabled"),
        ({"enabled": False, "requires_key": True, "consecutive_failures": 4}, "disabled"),
    ],
)
def test_feed_status_precedence_disabled_then_missing_key_then_never_run_then_failing(overrides, expected):
    assert feed_status(**(HEALTHY | overrides)) == expected
