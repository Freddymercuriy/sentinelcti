"""The vulnerability sink: merge-upsert, STIX 2.1 SDO, vuln.* events and asset matching."""

import dataclasses
import datetime as dt
from decimal import Decimal

from sqlalchemy import select

from app.feeds import base
from app.models import EventOutbox, Vulnerability, VulnerabilityMatch
from app.vulns import sink as vulns_sink
from app.vulns.kev import parse_kev_entry
from app.vulns.sink import vulnerability_sink
from app.vulns.stix import stix_id
from tests.helpers.factories import make_asset
from tests.helpers.vulns_factories import get_source, load_fixture, make_software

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


def kev_observation(cve_id):
    return parse_kev_entry(next(e for e in load_fixture("kev_catalog.json")["vulnerabilities"] if e["cveID"] == cve_id))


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


async def test_nvd_owns_description_and_cwes_and_kev_only_fills_empty_ones(session):
    kev = kev_observation("CVE-2024-3400")
    await vulnerability_sink(await sink_ctx(session, "cisa_kev"), [kev])
    row = await session.get(Vulnerability, "CVE-2024-3400")
    assert row.description.startswith("Palo Alto Networks PAN-OS GlobalProtect feature contains")
    assert row.cwe_ids == ["CWE-20", "CWE-77"] and row.stix["description"] == row.description

    await vulnerability_sink(await sink_ctx(session, "nvd"), [NVD_PAN_OS])
    assert (row.description, row.cwe_ids) == (NVD_PAN_OS.description, ["CWE-77"])

    again = await vulnerability_sink(await sink_ctx(session, "cisa_kev"), [kev])  # hourly full-list re-delivery
    assert (again.created, again.updated) == (0, 0)
    assert (row.description, row.cwe_ids) == (NVD_PAN_OS.description, ["CWE-77"])
    assert row.stix["description"] == NVD_PAN_OS.description


async def test_kev_added_is_announced_once_when_a_known_cve_enters_kev(session):
    listed = dt.datetime(2024, 4, 13, 9, 0, tzinfo=dt.UTC)  # the day after CISA listed CVE-2024-3400
    await vulnerability_sink(await sink_ctx(session, "nvd", now=listed), [NVD_PAN_OS])
    kev = kev_observation("CVE-2024-3400")
    first = await vulnerability_sink(await sink_ctx(session, "cisa_kev", now=listed), [kev])
    await vulnerability_sink(await sink_ctx(session, "cisa_kev", now=listed), [kev])
    rescored = dataclasses.replace(NVD_PAN_OS, cvss_score=Decimal("9.9"))  # NVD reports kev=None: never reverts
    await vulnerability_sink(await sink_ctx(session, "nvd", now=listed), [rescored])

    assert (first.created, first.updated) == (0, 1)
    row = await session.get(Vulnerability, "CVE-2024-3400")
    assert (row.kev, row.kev_date_added, row.kev_due_date) == (True, dt.date(2024, 4, 12), dt.date(2024, 4, 19))
    assert (row.kev_ransomware, row.kev_vendor, row.kev_product) == ("Known", "Palo Alto Networks", "PAN-OS")
    assert row.kev_required_action.startswith("Apply mitigations per vendor instructions")
    assert [e.event_type for e in await events(session)] == ["vuln.created", "vuln.kev_added"]
    [added] = await events(session, "vuln.kev_added")
    assert (added.entity_type, added.entity_id) == ("vulnerability", "CVE-2024-3400")
    assert added.payload == {
        "cve_id": "CVE-2024-3400",
        "cvss_score": 10.0,
        "cvss_severity": "critical",
        "kev": True,
        "kev_ransomware": "Known",
        "cwe_ids": ["CWE-77"],
        "vendors": ["paloaltonetworks"],
        "products": ["pan-os"],
        "kev_date_added": "2024-04-12",
        "kev_due_date": "2024-04-19",
        "kev_name": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
    }


async def test_a_cve_first_seen_in_kev_is_created_and_kev_added(session):
    listed = dt.datetime(2023, 10, 19, 12, 0, tzinfo=dt.UTC)  # the day after CISA listed CVE-2023-4966
    counts = await vulnerability_sink(
        await sink_ctx(session, "cisa_kev", now=listed), [kev_observation("CVE-2023-4966")]
    )
    assert counts.created == 1
    assert [(e.event_type, e.entity_id) for e in await events(session)] == [
        ("vuln.created", "CVE-2023-4966"),
        ("vuln.kev_added", "CVE-2023-4966"),
    ]
    [created] = await events(session, "vuln.created")
    assert (created.payload["kev"], created.payload["vendors"], created.payload["products"]) == (
        True,
        ["citrix"],
        ["netscaleradcandnetscalergateway"],
    )


async def test_old_kev_entries_are_stored_without_announcing_kev_added(session):
    """The first sync loads the whole catalogue (about 1,800 CVEs); only recent listings are news for alerting."""
    window = dt.timedelta(days=vulns_sink.KEV_ANNOUNCE_DAYS)
    edge = dataclasses.replace(kev_observation("CVE-2023-4966"), kev_date_added=NOW.date() - window)
    stale = dataclasses.replace(
        kev_observation("CVE-2023-20198"), kev_date_added=NOW.date() - window - dt.timedelta(days=1)
    )
    log4shell = kev_observation("CVE-2021-44228")  # listed 2021-12-10

    counts = await vulnerability_sink(await sink_ctx(session, "cisa_kev"), [edge, stale, log4shell])

    assert counts.created == 3
    rows = [await session.get(Vulnerability, cve) for cve in ("CVE-2023-4966", "CVE-2023-20198", "CVE-2021-44228")]
    assert all(row.kev for row in rows)
    assert len(await events(session, "vuln.created")) == 3
    assert [e.entity_id for e in await events(session, "vuln.kev_added")] == ["CVE-2023-4966"]


async def test_malformed_observations_are_rejected_and_duplicates_in_a_batch_merge(session):
    listed = dataclasses.replace(NVD_PAN_OS, kev=True, kev_date_added=dt.date(2024, 4, 12), cvss_score=None)
    items = [
        base.VulnerabilityObservation(cve_id="CVE-24-1"),
        base.VulnerabilityObservation(cve_id="not-a-cve"),
        dataclasses.replace(NVD_PAN_OS, cve_id="CVE-2024-0001", cvss_score=Decimal("11.0")),
        NVD_PAN_OS,
        listed,
    ]

    day_after_listing = dt.datetime(2024, 4, 13, 9, 0, tzinfo=dt.UTC)  # so the KEV listing is still news
    counts = await vulnerability_sink(await sink_ctx(session, now=day_after_listing), items)

    assert (counts.created, counts.updated, counts.rejected) == (1, 0, 3)
    rows = list((await session.execute(select(Vulnerability))).scalars())
    assert [(r.cve_id, r.cvss_score, r.kev, r.kev_date_added) for r in rows] == [
        ("CVE-2024-3400", Decimal("10.0"), True, dt.date(2024, 4, 12))
    ]
    assert [e.event_type for e in await events(session)] == ["vuln.created", "vuln.kev_added"]


async def test_the_batch_cves_are_matched_against_the_asset_inventory(session):
    firewall = await make_asset(session, type="hostname", value="fw1.example.com", criticality=5)
    await make_software(session, firewall, "Palo Alto Networks", "PAN-OS", "10.2.0")

    await vulnerability_sink(await sink_ctx(session), [NVD_PAN_OS])

    [match] = list((await session.execute(select(VulnerabilityMatch))).scalars())
    assert (match.cve_id, match.asset_id, match.match_type, match.status) == (
        "CVE-2024-3400",
        firewall.id,
        "cpe",
        "open",
    )
    assert [e.event_type for e in await events(session)] == ["vuln.created", "vuln.asset_match"]
    [matched] = await events(session, "vuln.asset_match")
    assert (matched.payload["asset_id"], matched.payload["match_type"]) == (str(firewall.id), "cpe")
