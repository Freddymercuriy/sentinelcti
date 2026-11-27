"""Exposure stats: definitions shared by GET /exposures/stats and (after the merge) the dashboard summary."""

from __future__ import annotations

import datetime as dt

from app.exposure import stats
from app.models.exposure import EXPOSURE_STATUSES, SEVERITIES
from tests.helpers.alerting_factories import make_exposure_row
from tests.helpers.exposure_factories import monitored_domain, seed_catalog

NOW = dt.datetime(2026, 11, 27, 12, 0, tzinfo=dt.UTC)


async def seeded(session):
    asset = await monitored_domain(session)
    breaches = {b.name: b for b in await seed_catalog(session)}
    rows = [
        ("Adobe", "new", "medium", NOW - dt.timedelta(days=1)),
        ("Adobe", "triaged", "high", NOW - dt.timedelta(days=6, hours=23)),
        ("Adobe", "closed", "medium", NOW - dt.timedelta(days=30)),
        ("Gawker", "reset_requested", "critical", NOW - dt.timedelta(days=8)),
        ("Gawker", "false_positive", "low", NOW - dt.timedelta(hours=2)),
        ("AshleyMadison", "new", "high", NOW - dt.timedelta(days=2)),
        ("Zoosk", "accepted_risk", "medium", NOW - dt.timedelta(days=7, minutes=1)),
        ("AlienStealerLogs", "reset_completed", "high", NOW - dt.timedelta(days=40)),
    ]
    for name, status, severity, detected in rows:
        extra = {"accepted_until": NOW + dt.timedelta(days=10)} if status == "accepted_risk" else {}
        await make_exposure_row(
            session,
            asset=asset,
            breach=breaches[name],
            status=status,
            severity=severity,
            first_detected_at=detected,
            **extra,
        )
    await session.commit()


async def test_open_and_new_7d_use_the_dashboard_definitions(session):
    await seeded(session)

    result = await stats.exposure_stats(session, NOW)

    assert result.open == 4  # new | triaged | reset_requested
    assert result.new_7d == 4  # first detected in the last 7 days, any status


async def test_status_and_open_severity_breakdowns_are_zero_filled(session):
    await seeded(session)

    result = await stats.exposure_stats(session, NOW)

    assert set(result.by_status) == set(EXPOSURE_STATUSES)
    assert result.by_status == {
        "new": 2,
        "triaged": 1,
        "reset_requested": 1,
        "reset_completed": 1,
        "closed": 1,
        "false_positive": 1,
        "accepted_risk": 1,
    }
    assert set(result.by_severity) == set(SEVERITIES)
    assert result.by_severity == {"info": 0, "low": 0, "medium": 1, "high": 2, "critical": 1}
    assert sum(result.by_severity.values()) == result.open


async def test_top_breaches_hide_sensitive_names_unless_allowed(session):
    await seeded(session)

    hidden = await stats.exposure_stats(session, NOW)
    shown = await stats.exposure_stats(session, NOW, include_sensitive=True)

    assert [(b.name, b.title, b.count) for b in hidden.top_breaches] == [
        ("Adobe", "Adobe", 3),
        ("Gawker", "Gawker", 2),
        ("restricted", "Sensitive breach (restricted)", 2),
        ("AlienStealerLogs", "ALIEN TXTBASE Stealer Logs", 1),
    ]
    assert [(b.name, b.count) for b in shown.top_breaches] == [
        ("Adobe", 3),
        ("Gawker", 2),
        ("AlienStealerLogs", 1),
        ("AshleyMadison", 1),
        ("Zoosk", 1),
    ]


async def test_empty_database(session):
    result = await stats.exposure_stats(session, NOW)

    assert (result.open, result.new_7d, result.top_breaches) == (0, 0, [])
    assert set(result.by_status.values()) == {0}


async def test_counters_match_the_dashboard_summary(session):
    from app.alerting import dashboard

    await seeded(session)

    ours = await stats.exposure_stats(session, NOW)
    theirs = (await dashboard.summary(session, now=NOW)).exposures

    assert (ours.open, ours.new_7d) == (theirs.open, theirs.new_7d)
