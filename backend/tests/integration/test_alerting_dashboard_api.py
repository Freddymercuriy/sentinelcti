"""/api/v1/dashboard: the documented response shapes, ``dashboard:read`` and query validation."""

from __future__ import annotations

import datetime as dt
from decimal import Decimal

import pytest

from tests.helpers.alerting_factories import make_feed_source, make_vuln_match, make_vulnerability
from tests.helpers.factories import make_alert, make_asset, make_breach, make_exposure, make_ioc

PATHS = ["/api/v1/dashboard/summary", "/api/v1/dashboard/timeseries?metric=alerts"]


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


async def test_summary_numbers_match_the_module_stats_endpoints(make_client, session):
    """The dashboard reuses each module's own counters, so a card never contradicts the module's page."""
    now = utcnow()
    kiosk = await make_asset(session, type="hostname", value="kiosk01.example.com", criticality=1)
    # CVSS 9.1 on a criticality-1 asset is not a critical risk; a KEV listing exactly 7 days old is not "added_7d".
    await make_vulnerability(session, "CVE-2024-6387", cvss_score=Decimal("9.1"))
    await make_vulnerability(
        session, "CVE-2023-20198", cvss_score=Decimal("5.0"), kev=True, kev_date_added=now.date() - dt.timedelta(days=7)
    )
    await make_vuln_match(session, cve_id="CVE-2024-6387", asset_id=kiosk.id)
    await make_vuln_match(session, cve_id="CVE-2023-20198", asset_id=kiosk.id)
    # New to the platform now, although the feed first saw it three days ago.
    await make_ioc(session, type="ipv4", value="203.0.113.45", last_seen=now - dt.timedelta(days=3))
    await session.commit()

    client = await make_client("viewer")
    summary = (await client.get("/api/v1/dashboard/summary")).json()
    vuln_stats = (await client.get("/api/v1/vulnerabilities/stats")).json()
    ioc_stats = (await client.get("/api/v1/iocs/stats")).json()

    assert summary["vulns"] == vuln_stats
    assert summary["iocs"]["active"] == ioc_stats["active"] == 1
    assert summary["iocs"]["new_24h"] == ioc_stats["new_24h"] == 1
    assert {kind: n for kind, n in summary["iocs"]["by_type"].items() if n} == ioc_stats["by_type"]


async def test_summary_returns_the_documented_shape(make_client, session):
    now = utcnow()
    firewall = await make_asset(session, type="hostname", value="fw01.example.com", criticality=5)
    await make_alert(session, severity="critical", created_at=now - dt.timedelta(minutes=5))
    await make_ioc(session, type="ipv4", value="203.0.113.45")
    await make_vulnerability(session, "CVE-2024-3400", kev=True, kev_date_added=now.date())
    await make_vuln_match(session, cve_id="CVE-2024-3400", asset_id=firewall.id)
    domain = await make_asset(session, value="example.com")
    await make_exposure(session, asset=domain, breach=await make_breach(session, "AlienStealerLogs"))
    await make_feed_source(
        session,
        "cisa_kev",
        name="CISA Known Exploited Vulnerabilities",
        enabled=True,
        requires_key=False,
        last_run_at=now,
        last_success_at=now,
        consecutive_failures=0,
    )
    await session.commit()

    r = await (await make_client("viewer")).get("/api/v1/dashboard/summary")

    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"alerts", "iocs", "vulns", "exposures", "feeds", "generated_at"}
    assert body["alerts"] == {
        "open_by_severity": {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 1},
        "new_24h": 1,
    }
    assert set(body["iocs"]) == {"active", "new_24h", "by_type"}
    assert (body["iocs"]["active"], body["iocs"]["new_24h"], body["iocs"]["by_type"]["ipv4"]) == (1, 1, 1)
    assert body["vulns"] == {"kev_total": 1, "kev_added_7d": 1, "open_matches": 1, "critical_open_matches": 1}
    assert body["exposures"] == {"open": 1, "new_7d": 1}
    feed = next(f for f in body["feeds"] if f["key"] == "cisa_kev")
    assert set(feed) == {"key", "name", "status", "last_success_at"}
    assert (feed["name"], feed["status"]) == ("CISA Known Exploited Vulnerabilities", "ok")
    assert dt.datetime.fromisoformat(feed["last_success_at"]) == now
    generated_at = dt.datetime.fromisoformat(body["generated_at"])
    assert generated_at.tzinfo is not None and abs(utcnow() - generated_at) < dt.timedelta(minutes=1)


async def test_timeseries_defaults_to_14_utc_days_ending_today(make_client, session):
    await make_alert(session, severity="high", created_at=utcnow())
    await session.commit()
    analyst = await make_client("analyst")

    before = utcnow().date()
    r = await analyst.get("/api/v1/dashboard/timeseries", params={"metric": "alerts"})
    after = utcnow().date()

    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["metric"], body["days"], len(body["points"])) == ("alerts", 14, 14)
    assert all(set(point) == {"date", "total", "breakdown"} for point in body["points"])
    dates = [dt.date.fromisoformat(point["date"]) for point in body["points"]]
    assert dates[-1] in {before, after}
    assert dates == [dates[-1] - dt.timedelta(days=13 - i) for i in range(14)]
    [hit] = [point for point in body["points"] if point["total"]]
    assert (hit["total"], hit["breakdown"]) == (1, {"info": 0, "low": 0, "medium": 0, "high": 1, "critical": 0})


@pytest.mark.parametrize("metric", ["iocs", "exposures", "kev"])
async def test_timeseries_serves_every_documented_metric(make_client, metric):
    r = await (await make_client("viewer")).get("/api/v1/dashboard/timeseries", params={"metric": metric, "days": 7})

    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["metric"], body["days"], len(body["points"])) == (metric, 7, 7)
    assert all(point["total"] == 0 for point in body["points"])
    if metric == "kev":
        assert all(point["breakdown"] == {} for point in body["points"])


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"metric": "users"},
        {"metric": "alerts", "days": 0},
        {"metric": "alerts", "days": 91},
        {"metric": "alerts", "days": "two"},
    ],
)
async def test_timeseries_rejects_invalid_queries(make_client, params):
    r = await (await make_client("analyst")).get("/api/v1/dashboard/timeseries", params=params)

    assert r.status_code == 422, r.text
    error = r.json()["error"]
    assert error["code"] == "validation_error"
    assert error["details"] and all({"loc", "msg", "type"} <= set(detail) for detail in error["details"])


@pytest.mark.parametrize("path", PATHS)
async def test_dashboard_requires_dashboard_read(client, make_client, path):
    assert (await client.get(path)).status_code == 401

    r = await (await make_client("service_reader")).get(path)
    assert (r.status_code, r.json()["error"]["code"]) == (403, "forbidden")

    for role in ("admin", "analyst", "viewer"):
        assert (await (await make_client(role)).get(path)).status_code == 200
