"""The vulnerability sink: merge-upsert, STIX 2.1 SDO, vuln.* events and asset matching."""

import dataclasses
import datetime as dt
from decimal import Decimal

from sqlalchemy import select

from app.feeds import base
from app.models import EventOutbox, Vulnerability
from app.vulns.sink import vulnerability_sink
from app.vulns.stix import stix_id
from tests.helpers.vulns_factories import get_source

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)
PAN_CPE = {"criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:-:*:*:*:*:*:*", "vulnerable": True}
NVD_PAN_OS = base.VulnerabilityObservation(
    cve_id="CVE-2024-3400",
    published=dt.datetime(2024, 4, 12, 8, 15, 8, 230000, tzinfo=dt.UTC),
    last_modified=dt.datetime(2024, 12, 20, 16, 51, 1, 437000, tzinfo=dt.UTC),
    description="A command injection vulnerability in the GlobalProtect feature of Palo Alto Networks PAN-OS.",
    cvss_version="3.1",
    cvss_score=Decimal("10.0"),
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cvss_severity="critical",
    cwe_ids=("CWE-77",),
    cpe_criteria=(PAN_CPE,),
    reference_urls=("https://security.paloaltonetworks.com/CVE-2024-3400",),
)


async def sink_ctx(session, key="nvd", now=NOW):
    return base.SinkContext(session=session, source=await get_source(session, key), run=None, now=now)


async def events(session, event_type=None):
    query = select(EventOutbox).order_by(EventOutbox.id)
    if event_type:
        query = query.where(EventOutbox.event_type == event_type)
    return list((await session.execute(query)).scalars())


async def test_a_new_cve_is_stored_with_a_stix_sdo_and_announced(session):
    counts = await vulnerability_sink(await sink_ctx(session), [NVD_PAN_OS])

    assert (counts.created, counts.updated, counts.rejected) == (1, 0, 0)
    row = await session.get(Vulnerability, "CVE-2024-3400")
    assert (row.published, row.last_modified) == (NVD_PAN_OS.published, NVD_PAN_OS.last_modified)
    assert (row.cvss_version, row.cvss_score, row.cvss_severity) == ("3.1", Decimal("10.0"), "critical")
    assert row.cvss_vector == NVD_PAN_OS.cvss_vector and row.description == NVD_PAN_OS.description
    assert row.cwe_ids == ["CWE-77"] and row.cpe_criteria == [PAN_CPE]
    assert row.reference_urls == ["https://security.paloaltonetworks.com/CVE-2024-3400"]
    assert row.kev is False
    assert row.stix["type"] == "vulnerability" and row.stix["id"] == stix_id("CVE-2024-3400")
    assert row.stix["name"] == "CVE-2024-3400" and row.stix["description"] == NVD_PAN_OS.description
    assert row.stix["created"] == "2024-04-12T08:15:08.230Z" and row.stix["modified"] == "2026-11-25T10:00:00.000Z"
    assert row.stix["external_references"] == [
        {"source_name": "cve", "external_id": "CVE-2024-3400"},
        {"source_name": "nvd", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3400"},
    ]
    [created] = await events(session)
    assert (created.event_type, created.entity_type, created.entity_id) == (
        "vuln.created",
        "vulnerability",
        "CVE-2024-3400",
    )
    assert created.payload == {
        "cve_id": "CVE-2024-3400",
        "cvss_score": 10.0,
        "cvss_severity": "critical",
        "kev": False,
        "kev_ransomware": None,
        "cwe_ids": ["CWE-77"],
        "vendors": ["paloaltonetworks"],
        "products": ["pan-os"],
    }


async def test_an_update_merges_only_provided_fields_and_is_counted_once(session):
    await vulnerability_sink(await sink_ctx(session), [NVD_PAN_OS])
    later = NOW + dt.timedelta(hours=1)
    rescored = dataclasses.replace(
        NVD_PAN_OS,
        last_modified=NVD_PAN_OS.last_modified + dt.timedelta(days=1),
        description=None,
        cvss_vector=None,
        cwe_ids=None,
        cpe_criteria=None,
        reference_urls=None,
        cvss_score=Decimal("9.8"),
    )

    counts = await vulnerability_sink(await sink_ctx(session, now=later), [rescored])

    assert (counts.created, counts.updated) == (0, 1)
    row = await session.get(Vulnerability, "CVE-2024-3400")
    assert row.cvss_score == Decimal("9.8") and row.last_modified == rescored.last_modified
    assert row.description == NVD_PAN_OS.description and row.cvss_vector == NVD_PAN_OS.cvss_vector
    assert row.cwe_ids == ["CWE-77"] and row.cpe_criteria == [PAN_CPE] and len(row.reference_urls) == 1
    assert row.stix["created"] == "2024-04-12T08:15:08.230Z" and row.stix["modified"] == "2026-11-25T11:00:00.000Z"
    assert [e.event_type for e in await events(session)] == ["vuln.created"]  # updates are not announced

    unchanged = await vulnerability_sink(await sink_ctx(session, now=later + dt.timedelta(hours=1)), [rescored])
    assert (unchanged.created, unchanged.updated) == (0, 0)
    assert (await session.get(Vulnerability, "CVE-2024-3400")).stix["modified"] == "2026-11-25T11:00:00.000Z"
