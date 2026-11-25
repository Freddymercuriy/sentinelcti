import copy
import datetime as dt

import httpx
import pytest
import respx

from app.core.http import OutboundHTTPError
from app.feeds import base
from app.vulns.common import FeedFormatError
from app.vulns.kev import KEV_URL, CisaKevConnector, parse_kev_entry
from tests.helpers.vulns_factories import load_fixture

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)


def make_ctx(client):
    return base.FeedContext(
        source_key="cisa_kev", cursor={}, api_key=None, config={}, client=client, now=NOW, default_confidence=50
    )


async def no_sleep(_seconds):
    return None


async def collect(connector):
    async with httpx.AsyncClient() as client:
        return [batch async for batch in connector.fetch(make_ctx(client))]


def kev_entry(cve_id):
    return next(e for e in load_fixture("kev_catalog.json")["vulnerabilities"] if e["cveID"] == cve_id)


def test_kev_entry_maps_every_documented_field():
    entry = kev_entry("CVE-2024-3400")
    assert parse_kev_entry(entry) == base.VulnerabilityObservation(
        cve_id="CVE-2024-3400",
        description=entry["shortDescription"],
        cwe_ids=("CWE-20", "CWE-77"),
        kev=True,
        kev_date_added=dt.date(2024, 4, 12),
        kev_due_date=dt.date(2024, 4, 19),
        kev_ransomware="Known",
        kev_required_action=entry["requiredAction"],
        kev_vendor="Palo Alto Networks",
        kev_product="PAN-OS",
        kev_name="Palo Alto Networks PAN-OS Command Injection Vulnerability",
    )


def test_kev_entry_leaves_nvd_owned_fields_unset_and_drops_notes():
    obs = parse_kev_entry(kev_entry("CVE-2021-44228"))
    assert obs.published is None and obs.last_modified is None and obs.cvss_score is None
    assert obs.cpe_criteria is None and obs.reference_urls is None
    assert "notes" not in repr(obs) and "nvd.nist.gov" not in repr(obs)


def test_description_falls_back_and_empty_values_are_not_provided():
    entry = copy.deepcopy(kev_entry("CVE-2015-3246"))
    entry.update(
        cveID=" cve-2015-3246 ",
        shortDescription="  ",
        description="Fallback description",
        knownRansomwareCampaignUse="unknown",
        dueDate="not-a-date",
    )
    obs = parse_kev_entry(entry)
    assert obs.cve_id == "CVE-2015-3246"
    assert obs.description == "Fallback description"
    assert obs.cwe_ids is None  # real entry with "cwes": []
    assert (obs.kev_ransomware, obs.kev_due_date) == ("Unknown", None)
    assert parse_kev_entry({"vendorProject": "Acme"}) is None
    assert parse_kev_entry("not an object") is None


@respx.mock
async def test_connector_yields_kev_batches_with_the_catalogue_cursor_on_the_last_one():
    route = respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=load_fixture("kev_catalog.json")))

    batches = await collect(CisaKevConnector(batch_size=4, sleep=no_sleep))

    assert route.call_count == 1
    assert [len(b.vulnerabilities) for b in batches] == [4, 2]
    assert [b.fetched_count for b in batches] == [4, 2]
    assert batches[0].cursor is None
    assert batches[-1].cursor == {
        "catalog_version": "2026.11.24",
        "date_released": "2026-11-24T17:47:46.199Z",
        "count": 6,
    }
    ids = [v.cve_id for b in batches for v in b.vulnerabilities]
    assert ids[:2] == ["CVE-2026-132224", "CVE-2024-3400"] and len(ids) == 6
    assert all(v.kev is True for b in batches for v in b.vulnerabilities)


@respx.mock
async def test_default_batches_hold_at_most_2000_observations():
    template = kev_entry("CVE-2024-3400")
    doc = load_fixture("kev_catalog.json")
    doc["vulnerabilities"] = [dict(template, cveID=f"CVE-2024-{100000 + i}") for i in range(4500)]
    doc["count"] = 4500
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=doc))

    batches = await collect(CisaKevConnector(sleep=no_sleep))

    assert CisaKevConnector.key == "cisa_kev"
    assert [len(b.vulnerabilities) for b in batches] == [2000, 2000, 500]


@respx.mock
async def test_transient_errors_are_retried():
    respx.get(KEV_URL).mock(
        side_effect=[httpx.Response(503), httpx.Response(200, json=load_fixture("kev_catalog.json"))]
    )
    batches = await collect(CisaKevConnector(sleep=no_sleep))
    assert sum(len(b.vulnerabilities) for b in batches) == 6


@respx.mock
@pytest.mark.parametrize(
    ("response", "error"),
    [
        (httpx.Response(404), OutboundHTTPError),
        (httpx.Response(200, content=b"<html>maintenance</html>"), FeedFormatError),
        (httpx.Response(200, json={"vulnerabilities": "nope"}), FeedFormatError),
        (httpx.Response(200, json={"title": "CISA Catalog", "vulnerabilities": []}), FeedFormatError),
    ],
)
async def test_errors_and_malformed_catalogues_fail_the_run(response, error):
    respx.get(KEV_URL).mock(return_value=response)
    with pytest.raises(error):
        await collect(CisaKevConnector(sleep=no_sleep))
