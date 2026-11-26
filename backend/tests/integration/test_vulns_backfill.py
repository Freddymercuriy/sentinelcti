"""KEV backfill: KEV CVEs that NVD never sent us are fetched one by one (cveId=) through the NVD parser + sink."""

import datetime as dt
from decimal import Decimal

import httpx
import respx
from sqlalchemy import func, select

from app.models import FeedRun, Vulnerability
from app.vulns import backfill
from app.vulns.nvd import NVD_URL
from tests.helpers.vulns_factories import get_source, load_fixture, make_vulnerability

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)
UNSCORED = {
    "cvss_version": None,
    "cvss_score": None,
    "cvss_vector": None,
    "cvss_severity": None,
    "published": None,
    "last_modified": None,
}


async def kev_only(session, cve_id, added, **kw):
    """A CVE as stored from the KEV catalogue alone: no NVD dates, no CVSS."""
    values = UNSCORED | {"kev": True, "kev_date_added": added, "description": "KEV short description."} | kw
    return await make_vulnerability(session, cve_id, **values)


def nvd_by_cve_id(request):
    if request.url.params.get("cveId") == "CVE-2021-44228":
        return httpx.Response(200, json=load_fixture("nvd_cve_2021_44228.json"))
    return httpx.Response(200, json=load_fixture("nvd_empty.json"))


@respx.mock
async def test_unscored_kev_cves_are_fetched_from_nvd_without_moving_the_nvd_schedule(session, fake_redis):
    await kev_only(session, "CVE-2021-44228", dt.date(2021, 12, 10))
    await make_vulnerability(session, "CVE-2023-4966", kev=True)  # already scored by NVD
    await make_vulnerability(session, "CVE-2024-0001", **UNSCORED)  # not in KEV
    await session.commit()
    route = respx.get(NVD_URL).mock(side_effect=nvd_by_cve_id)

    outcome = await backfill.backfill_kev(now=NOW, sleep=_no_sleep)

    assert (outcome.status, outcome.fetched, outcome.created, outcome.updated) == ("success", 1, 0, 1)
    assert [c.request.url.params["cveId"] for c in route.calls] == ["CVE-2021-44228"]
    session.expire_all()
    row = await session.get(Vulnerability, "CVE-2021-44228")
    assert (row.cvss_version, row.cvss_score, row.cvss_severity) == ("3.1", Decimal("10.0"), "critical")
    assert row.description.startswith("Apache Log4j2") and row.last_modified is not None
    nvd = await get_source(session, "nvd")
    assert (nvd.cursor, nvd.last_run_at, nvd.consecutive_failures) == ({}, None, 0)


@respx.mock
async def test_each_run_is_capped_newest_kev_additions_first_and_paced(session, fake_redis):
    await kev_only(session, "CVE-2021-44228", dt.date(2021, 12, 10))
    await kev_only(session, "CVE-2023-4966", dt.date(2023, 10, 18))
    await kev_only(session, "CVE-2024-3400", dt.date(2024, 4, 12))
    await session.commit()
    route = respx.get(NVD_URL).mock(side_effect=nvd_by_cve_id)
    sleeps = []

    async def record_sleep(seconds):
        sleeps.append(seconds)

    await backfill.backfill_kev(now=NOW, limit=2, sleep=record_sleep)

    assert [c.request.url.params["cveId"] for c in route.calls] == ["CVE-2024-3400", "CVE-2023-4966"]
    assert sleeps == [6.0]  # keyless NVD pacing between requests
    assert backfill.BACKFILL_LIMIT == 50


async def test_nothing_to_backfill_means_no_run(session, fake_redis):
    await make_vulnerability(session, "CVE-2023-4966", kev=True)
    await session.commit()
    assert await backfill.backfill_kev(now=NOW, sleep=_no_sleep) is None
    assert await session.scalar(select(func.count()).select_from(FeedRun)) == 0


async def _no_sleep(_seconds):
    return None
