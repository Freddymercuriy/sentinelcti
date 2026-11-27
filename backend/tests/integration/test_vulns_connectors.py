"""Plugin registration: ``app.vulns.connectors`` registers the KEV/NVD connectors and the vulnerability sink."""

import datetime as dt

import httpx
import respx
from sqlalchemy import func, select

from app.feeds import base
from app.feeds.runner import run_feed
from app.models import EventOutbox, Vulnerability
from app.vulns.kev import KEV_URL, CisaKevConnector
from app.vulns.nvd import NvdConnector
from app.vulns.sink import vulnerability_sink
from tests.helpers.vulns_factories import get_source, load_fixture

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)


def test_loading_plugins_registers_the_vulns_connectors_and_sink(monkeypatch):
    monkeypatch.setattr(base, "_plugins_loaded", False)
    base.load_plugins()
    assert base.CONNECTORS["cisa_kev"] is CisaKevConnector
    assert base.CONNECTORS["nvd"] is NvdConnector
    assert base.SINKS["vulnerability"] is vulnerability_sink


@respx.mock
async def test_a_kev_run_goes_through_the_registered_connector_and_sink(session, fake_redis, monkeypatch):
    monkeypatch.setattr(base, "_plugins_loaded", False)
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=load_fixture("kev_catalog.json")))

    outcome = await run_feed("cisa_kev", now=NOW)

    assert (outcome.status, outcome.fetched, outcome.created, outcome.updated, outcome.error) == (
        "success",
        6,
        6,
        0,
        None,
    )
    kev_rows = select(func.count()).select_from(Vulnerability).where(Vulnerability.kev.is_(True))
    assert await session.scalar(kev_rows) == 6
    types = list((await session.execute(select(EventOutbox.event_type))).scalars())
    # Only CVE-2026-132224, listed the day before NOW, is announced; the other five are catalogue history.
    assert (types.count("vuln.created"), types.count("vuln.kev_added")) == (6, 1)
    assert (await get_source(session, "cisa_kev")).cursor["catalog_version"] == "2026.11.24"

    again = await run_feed("cisa_kev", now=NOW + dt.timedelta(hours=1))
    assert (again.status, again.created, again.updated) == ("success", 0, 0)
