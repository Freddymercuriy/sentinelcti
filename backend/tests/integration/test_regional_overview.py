"""``GET /regional/overview`` (Stage 7): incident counts for the last 7 and 30 days and the pipeline switches.

Counts follow the incident feed's default (incidents reviewed as irrelevant are left out) and its ``since`` filter
(``last_seen_at``). The switches mirror ``GET /regional/settings`` and the enabled sources; nothing here changes
them.
"""

from __future__ import annotations

import datetime as dt
from decimal import Decimal

from sqlalchemy import update

from app.models import RegionalIncident, RegionalSettings, utcnow
from app.regional.schemas import Category
from tests.helpers.regional_factories import make_regional_source

CATEGORIES = Category.__args__  # type: ignore[attr-defined]


async def make_incident(session, *, days_ago: float, **kw) -> RegionalIncident:
    seen = utcnow() - dt.timedelta(days=days_ago)
    values = {
        "title": "Masked incident title",
        "category": "phishing_fraud",
        "severity": "high",
        "countries": ["UZ"],
        "first_seen_at": seen,
        "last_seen_at": seen,
        "confidence": Decimal("0.600"),
        "source_count": 1,
        "independent_source_count": 1,
    } | kw
    incident = RegionalIncident(**values)
    session.add(incident)
    await session.flush()
    return incident


async def test_overview_counts_the_incidents_seen_in_each_window(make_client, session):
    await make_incident(session, days_ago=0.1, countries=["UZ", "KZ"], category="ransomware", severity="critical")
    await make_incident(session, days_ago=3, countries=["UZ"], category="phishing_fraud", severity="high")
    await make_incident(
        session, days_ago=10, countries=[], global_critical=True, category="vulnerability", severity="critical"
    )
    await make_incident(session, days_ago=40, countries=["TJ"], category="defacement", severity="low")  # too old
    await make_incident(session, days_ago=0.1, countries=["TM"], review_status="irrelevant")  # hidden like the feed
    await session.commit()
    viewer = await make_client("viewer")

    resp = await viewer.get("/api/v1/regional/overview")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    week, month = body["windows"]
    assert (week["days"], month["days"]) == (7, 30)
    assert (week["total"], month["total"]) == (2, 3)
    assert week["by_country"] == {"UZ": 2, "KZ": 1, "KG": 0, "TJ": 0, "TM": 0}
    assert month["by_country"] == {"UZ": 2, "KZ": 1, "KG": 0, "TJ": 0, "TM": 0}
    assert (week["without_country"], month["without_country"]) == (0, 1)
    assert week["by_severity"] == {"info": 0, "low": 0, "medium": 0, "high": 1, "critical": 1}
    assert month["by_severity"]["critical"] == 2
    assert tuple(week["by_category"]) == CATEGORIES
    assert week["by_category"]["ransomware"] == 1 and month["by_category"]["vulnerability"] == 1
    assert week["by_category"]["defacement"] == 0
    since = dt.datetime.fromisoformat(week["since"])
    assert dt.timedelta(days=7) - dt.timedelta(minutes=5) < dt.datetime.fromisoformat(body["generated_at"]) - since
    assert set(body) == {"generated_at", "windows", "pipeline"}


async def test_overview_is_empty_but_complete_without_incidents(make_client, session):
    viewer = await make_client("viewer")
    body = (await viewer.get("/api/v1/regional/overview")).json()
    for window in body["windows"]:
        assert window["total"] == 0 and window["without_country"] == 0
        assert set(window["by_country"].values()) == {0} and set(window["by_severity"].values()) == {0}


async def test_pipeline_switches_are_off_by_default(make_client, session):
    viewer = await make_client("viewer")
    pipeline = (await viewer.get("/api/v1/regional/overview")).json()["pipeline"]
    assert pipeline == {
        "llm_enabled": False,
        "media_enabled": False,
        "vision_enabled": False,
        "publishing_enabled": False,
        "telegram_sources_enabled": 0,
        "onion_sources_enabled": 0,
    }


async def test_pipeline_switches_follow_the_settings_and_the_enabled_sources(make_client, session):
    now = utcnow().isoformat()
    await session.execute(
        update(RegionalSettings)
        .where(RegionalSettings.id == 1)
        .values(
            llm={"enabled": True, "telegram_content_allowed": False, "daily_budget_usd": 0},
            media={"enabled": True, "vision_enabled": True},
            publishing={"enabled": True, "enabled_at": now},
        )
    )
    await make_regional_source(session, "tg_one", connector="telegram_web", config={"username": "example_one"})
    await make_regional_source(session, "tg_two", connector="telegram_mtproto", config={"username": "example_two"})
    await make_regional_source(
        session, "tg_off", connector="telegram_web", enabled=False, config={"username": "example_off"}
    )
    await make_regional_source(session, "onion_off", connector="onion", enabled=False, config={})
    await session.commit()
    viewer = await make_client("viewer")
    pipeline = (await viewer.get("/api/v1/regional/overview")).json()["pipeline"]
    assert pipeline == {
        "llm_enabled": True,
        "media_enabled": True,
        "vision_enabled": True,
        "publishing_enabled": True,
        "telegram_sources_enabled": 2,
        "onion_sources_enabled": 0,
    }


async def test_overview_needs_regional_read(make_client, session):
    reader = await make_client("service_reader")
    assert (await reader.get("/api/v1/regional/overview")).status_code == 403
    for role in ("viewer", "analyst", "admin"):
        assert (await (await make_client(role)).get("/api/v1/regional/overview")).status_code == 200, role
