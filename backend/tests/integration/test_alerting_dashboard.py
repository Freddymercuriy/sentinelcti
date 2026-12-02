"""Dashboard aggregates (docs/API.md "Dashboard and realtime stream"): summary blocks and daily timeseries.

The service takes ``now`` so every window boundary is checked against a fixed clock. Rows owned by other
modules (IOCs, vulnerabilities, matches, exposures, feeds) are inserted with factories.
"""

from __future__ import annotations

import datetime as dt
from decimal import Decimal

from sqlalchemy import text

from app.alerting import dashboard
from app.models.alerting import SEVERITIES
from app.models.intel import IOC_TYPES
from tests.helpers.alerting_factories import (
    make_exposure_row,
    make_feed_source,
    make_integration,
    make_vuln_match,
    make_vulnerability,
)
from tests.helpers.factories import make_alert, make_asset, make_breach, make_ioc

NOW = dt.datetime(2026, 11, 26, 10, 0, tzinfo=dt.UTC)
TODAY = NOW.date()
MINUTE, HOUR, DAY = dt.timedelta(minutes=1), dt.timedelta(hours=1), dt.timedelta(days=1)
# EICAR test file hashes: realistic indicator values that name no real malware.
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def utc(*args: int) -> dt.datetime:
    return dt.datetime(*args, tzinfo=dt.UTC)


# --------------------------------------------------------------------------- summary


async def test_summary_on_an_empty_database_is_zero_filled(session):
    out = (await dashboard.summary(session, now=NOW)).model_dump(mode="json")

    assert out["alerts"] == {"open_by_severity": dict.fromkeys(SEVERITIES, 0), "new_24h": 0}
    assert out["iocs"] == {"active": 0, "new_24h": 0, "by_type": dict.fromkeys(IOC_TYPES, 0)}
    assert out["vulns"] == {"kev_total": 0, "kev_added_7d": 0, "open_matches": 0, "critical_open_matches": 0}
    assert out["exposures"] == {"open": 0, "new_7d": 0}
    assert isinstance(out["feeds"], list)  # feat/vulns seeds feed_sources rows
    assert out["generated_at"] == "2026-11-26T10:00:00Z"


async def test_summary_alerts_open_by_severity_and_created_in_the_last_24h(session):
    for status, severity, age in [
        ("new", "critical", HOUR),
        ("acknowledged", "high", 2 * HOUR),
        ("in_progress", "high", 30 * HOUR),
        ("resolved", "critical", 3 * HOUR),
        ("false_positive", "low", 5 * HOUR),
        ("suppressed", "medium", 40 * HOUR),
    ]:
        await make_alert(session, status=status, severity=severity, created_at=NOW - age)
    await session.commit()

    alerts = (await dashboard.summary(session, now=NOW)).alerts

    assert alerts.open_by_severity == {"info": 0, "low": 0, "medium": 0, "high": 2, "critical": 1}
    assert alerts.new_24h == 4


async def test_summary_iocs_active_by_type_and_new_to_the_platform_in_the_last_24h(session):
    # new_24h counts by created_at, exactly like GET /iocs/stats: new to the platform, whatever the feed reports.
    async def ioc(kind, value, *, created, last_seen, **kw):
        return await make_ioc(session, type=kind, value=value, last_seen=last_seen, created_at=created, **kw)

    await ioc("ipv4", "203.0.113.45", created=NOW - HOUR, last_seen=NOW - HOUR)
    await ioc("domain", "update-check.bad.example", created=NOW - 2 * HOUR, last_seen=NOW - 2 * HOUR)
    await ioc("domain", "cdn-sync.bad.example", created=NOW - 3 * DAY, last_seen=NOW - 3 * DAY)
    await ioc("url", "http://203.0.113.104:42269/i", created=NOW - 10 * DAY, last_seen=NOW - 30 * MINUTE)  # re-reported
    await ioc("sha256", EICAR_SHA256, created=NOW - 4 * HOUR, last_seen=NOW - 4 * HOUR, status="expired")
    await ioc("md5", EICAR_MD5, created=NOW - 20 * DAY, last_seen=NOW - 20 * DAY, status="false_positive")
    await ioc("domain", "cdn.example.com", created=NOW - 25 * HOUR, last_seen=NOW - 25 * HOUR, status="allowlisted")
    await session.commit()

    iocs = (await dashboard.summary(session, now=NOW)).iocs

    assert iocs.active == 4
    assert iocs.by_type == {"ipv4": 1, "ipv6": 0, "domain": 2, "url": 1, "md5": 0, "sha1": 0, "sha256": 0}
    assert iocs.new_24h == 3  # ipv4, update-check domain, expired sha256


async def test_summary_vulns_kev_totals_and_open_matches(session):
    fw = await make_asset(session, type="hostname", value="fw01.example.com", criticality=5)
    vpn = await make_asset(session, type="hostname", value="vpn.example.com", criticality=4)
    await make_vulnerability(session, "CVE-2024-3400", kev=True, kev_date_added=TODAY - 2 * DAY)
    await make_vulnerability(
        session, "CVE-2023-4966", kev=True, kev_date_added=TODAY - 7 * DAY, cvss_score=Decimal("9.4")
    )
    await make_vulnerability(session, "CVE-2023-20198", kev=True, kev_date_added=TODAY - 8 * DAY)
    await make_vulnerability(session, "CVE-2024-6387", kev=False, cvss_score=Decimal("8.1"), cvss_severity="HIGH")
    await make_vuln_match(session, cve_id="CVE-2024-3400", asset_id=fw.id)
    await make_vuln_match(session, cve_id="CVE-2023-4966", asset_id=vpn.id)
    await make_vuln_match(session, cve_id="CVE-2023-4966", asset_id=fw.id, status="mitigated")
    await make_vuln_match(session, cve_id="CVE-2024-6387", asset_id=fw.id)
    await make_vuln_match(session, cve_id="CVE-2023-20198", asset_id=vpn.id, status="false_positive")
    await session.commit()

    vulns = (await dashboard.summary(session, now=NOW)).vulns

    # As GET /vulnerabilities/stats: listed within the last 7 days (TODAY - 7 is out); critical by platform risk.
    assert vulns.model_dump() == {"kev_total": 3, "kev_added_7d": 1, "open_matches": 3, "critical_open_matches": 2}


async def test_summary_exposures_open_and_detected_in_the_last_7d(session):
    domain = await make_asset(session, value="example.com")
    breach = await make_breach(session, "AlienStealerLogs", title="Alien Stealer Logs", is_stealer_log=True)
    for status, age, extra in [
        ("new", DAY, {}),
        ("triaged", 3 * DAY, {}),
        ("reset_requested", 10 * DAY, {}),
        ("reset_completed", 2 * DAY, {}),
        ("closed", 20 * DAY, {"closed_at": NOW - DAY}),
        ("false_positive", 6 * DAY, {}),
        ("accepted_risk", 30 * DAY, {"accepted_until": NOW + 30 * DAY}),
    ]:
        await make_exposure_row(
            session, asset=domain, breach=breach, status=status, first_detected_at=NOW - age, **extra
        )
    await session.commit()

    exposures = (await dashboard.summary(session, now=NOW)).exposures

    assert exposures.model_dump() == {"open": 3, "new_7d": 4}


async def test_summary_feed_health(session):
    await make_integration(session, "nvd")
    await make_integration(session, "otx", enabled=False)
    await make_integration(session, "misp", has_secret=False)
    healthy = {
        "enabled": True,
        "requires_key": False,
        "integration_name": None,
        "last_run_at": NOW - HOUR,
        "last_success_at": NOW - HOUR,
        "consecutive_failures": 0,
    }
    feeds = {
        "nvd": ("NVD CVE API 2.0", {"requires_key": True, "integration_name": "nvd"}, "ok"),
        "cisa_kev": (
            "CISA Known Exploited Vulnerabilities",
            {"last_run_at": None, "last_success_at": None},
            "never_run",
        ),
        "urlhaus": ("abuse.ch URLhaus", {"enabled": False}, "disabled"),
        "threatfox": ("abuse.ch ThreatFox", {"last_success_at": NOW - 6 * HOUR, "consecutive_failures": 2}, "failing"),
        "malwarebazaar": (
            "abuse.ch MalwareBazaar",
            {"requires_key": True, "integration_name": "abusech"},
            "missing_key",
        ),
        "otx": ("AlienVault OTX", {"requires_key": True, "integration_name": "otx"}, "missing_key"),
        "misp": ("MISP", {"requires_key": True, "integration_name": "misp"}, "missing_key"),
    }
    for key, (name, overrides, _) in feeds.items():
        await make_feed_source(session, key, name=name, **(healthy | overrides))
    await session.commit()

    out = await dashboard.summary(session, now=NOW)

    by_key = {feed.key: feed for feed in out.feeds}
    assert {key: by_key[key].status for key in feeds} == {key: status for key, (_, _, status) in feeds.items()}
    assert by_key["nvd"].name == "NVD CVE API 2.0"
    assert by_key["threatfox"].last_success_at == NOW - 6 * HOUR
    assert by_key["cisa_kev"].last_success_at is None
    assert [feed.key for feed in out.feeds] == sorted(by_key)
    assert all(set(feed.model_dump()) == {"key", "name", "status", "last_success_at"} for feed in out.feeds)


async def test_summary_feed_health_covers_the_intel_feeds_only(session):
    from tests.helpers.regional_factories import make_regional_source

    await make_regional_source(session, "kun_uz", enabled=False)
    await session.commit()
    out = await dashboard.summary(session, now=NOW)
    assert "kun_uz" not in {feed.key for feed in out.feeds}
    assert {feed.key for feed in out.feeds} == {
        "nvd",
        "cisa_kev",
        "urlhaus",
        "malwarebazaar",
        "threatfox",
        "otx",
        "misp",
    }


# --------------------------------------------------------------------------- timeseries


async def test_timeseries_alerts_by_severity_per_utc_day(session):
    for severity, created_at in [
        ("medium", utc(2026, 11, 23, 23, 59, 59)),  # just before the window
        ("low", utc(2026, 11, 24, 0, 0)),  # first instant of the window
        ("high", utc(2026, 11, 25, 12, 0)),
        ("critical", utc(2026, 11, 25, 23, 59, 59)),
        ("critical", utc(2026, 11, 26, 0, 0)),
        ("high", NOW),
    ]:
        await make_alert(session, severity=severity, created_at=created_at)
    await session.commit()

    out = await dashboard.timeseries(session, "alerts", days=3, now=NOW)

    assert (out.metric, out.days) == ("alerts", 3)
    assert [(p.date, p.total) for p in out.points] == [
        (dt.date(2026, 11, 24), 1),
        (dt.date(2026, 11, 25), 2),
        (dt.date(2026, 11, 26), 2),
    ]
    assert out.points[1].breakdown == {"info": 0, "low": 0, "medium": 0, "high": 1, "critical": 1}
    assert all(set(p.breakdown) == set(SEVERITIES) for p in out.points)


async def test_timeseries_buckets_by_utc_day_whatever_the_session_time_zone(session):
    await make_alert(session, created_at=utc(2026, 11, 25, 23, 30))
    await session.commit()
    await session.execute(text("SET LOCAL TIME ZONE 'Pacific/Kiritimati'"))  # UTC+14: already the 26th there

    out = await dashboard.timeseries(session, "alerts", days=2, now=NOW)

    assert [(p.date, p.total) for p in out.points] == [(dt.date(2026, 11, 25), 1), (dt.date(2026, 11, 26), 0)]


async def test_timeseries_iocs_by_type_on_their_first_seen_day(session):
    await make_ioc(session, type="ipv4", value="203.0.113.45", last_seen=utc(2026, 11, 26, 8, 0))
    await make_ioc(session, type="url", value="http://203.0.113.104:42269/i", last_seen=utc(2026, 11, 26, 9, 0))
    await make_ioc(session, type="domain", value="update-check.bad.example", last_seen=utc(2026, 11, 25, 7, 0))
    await make_ioc(
        session, type="domain", value="cdn-sync.bad.example", status="expired", last_seen=utc(2026, 11, 25, 22, 0)
    )
    await make_ioc(session, type="sha256", value=EICAR_SHA256, last_seen=utc(2026, 11, 13, 0, 0))  # window start
    await make_ioc(session, type="md5", value=EICAR_MD5, last_seen=utc(2026, 11, 12, 23, 0))  # before the window
    resighted = await make_ioc(session, type="ipv4", value="198.51.100.23", last_seen=utc(2026, 11, 26, 9, 30))
    resighted.first_seen = utc(2026, 10, 1)
    await session.commit()

    out = await dashboard.timeseries(session, "iocs", days=14, now=NOW)

    assert (len(out.points), out.points[0].date, out.points[-1].date) == (14, dt.date(2026, 11, 13), TODAY)
    assert {p.date: p.total for p in out.points if p.total} == {
        dt.date(2026, 11, 13): 1,
        dt.date(2026, 11, 25): 2,
        TODAY: 2,
    }
    assert out.points[-1].breakdown == {"ipv4": 1, "ipv6": 0, "domain": 0, "url": 1, "md5": 0, "sha1": 0, "sha256": 0}
    assert out.points[-2].breakdown["domain"] == 2


async def test_timeseries_exposures_by_severity_on_their_detection_day(session):
    domain = await make_asset(session, value="example.com")
    breach = await make_breach(session, "AlienStealerLogs", title="Alien Stealer Logs", is_stealer_log=True)
    for severity, detected_at in [
        ("critical", utc(2026, 11, 26, 1, 0)),
        ("high", utc(2026, 11, 26, 9, 0)),
        ("medium", utc(2026, 11, 24, 12, 0)),
        ("low", utc(2026, 11, 23, 12, 0)),  # before the window
    ]:
        await make_exposure_row(session, asset=domain, breach=breach, severity=severity, first_detected_at=detected_at)
    await session.commit()

    out = await dashboard.timeseries(session, "exposures", days=3, now=NOW)

    assert [(p.date, p.total) for p in out.points] == [
        (dt.date(2026, 11, 24), 1),
        (dt.date(2026, 11, 25), 0),
        (dt.date(2026, 11, 26), 2),
    ]
    assert out.points[-1].breakdown == {"info": 0, "low": 0, "medium": 0, "high": 1, "critical": 1}


async def test_timeseries_kev_counts_catalogue_additions_without_breakdown(session):
    await make_vulnerability(session, "CVE-2024-3400", kev=True, kev_date_added=TODAY)
    await make_vulnerability(session, "CVE-2023-4966", kev=True, kev_date_added=TODAY)
    await make_vulnerability(session, "CVE-2023-20198", kev=True, kev_date_added=TODAY - DAY)
    await make_vulnerability(session, "CVE-2021-44228", kev=True, kev_date_added=dt.date(2021, 12, 10))
    await make_vulnerability(session, "CVE-2024-6387", kev=False, cvss_score=Decimal("8.1"))
    await session.commit()

    out = await dashboard.timeseries(session, "kev", days=3, now=NOW)

    assert [(p.date, p.total, p.breakdown) for p in out.points] == [
        (dt.date(2026, 11, 24), 0, {}),
        (dt.date(2026, 11, 25), 1, {}),
        (dt.date(2026, 11, 26), 2, {}),
    ]
