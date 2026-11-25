import datetime as dt

from sqlalchemy import select

from app.models import EventOutbox, VulnerabilityMatch
from app.vulns import matching
from tests.helpers.factories import make_asset
from tests.helpers.vulns_factories import make_software, make_vulnerability

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)
KERNEL_RANGE = {
    "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
    "vulnerable": True,
    "versionStartIncluding": "5.0",
    "versionEndExcluding": "5.4.260",
}
PAN_EXACT = {"criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:-:*:*:*:*:*:*", "vulnerable": True}
PAN_PLATFORM = {"criteria": "cpe:2.3:h:paloaltonetworks:pa-220:-:*:*:*:*:*:*:*", "vulnerable": False}
ACME_ANY = {"criteria": "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*", "vulnerable": True}


async def all_matches(session):
    rows = await session.execute(select(VulnerabilityMatch).order_by(VulnerabilityMatch.matched_on))
    return list(rows.scalars())


async def match_events(session):
    rows = await session.execute(
        select(EventOutbox).where(EventOutbox.event_type == "vuln.asset_match").order_by(EventOutbox.id)
    )
    return list(rows.scalars())


async def test_versioned_software_matches_only_inside_the_vulnerable_range(session):
    vuln = await make_vulnerability(session, "CVE-2023-5178", cpe_criteria=[KERNEL_RANGE], cwe_ids=["CWE-416"])
    inside = await make_asset(session, type="hostname", value="web1.example.com", criticality=4)
    outside = await make_asset(session, type="hostname", value="web2.example.com")
    await make_software(session, inside, "linux", "linux_kernel", "5.4.10")
    await make_software(session, outside, "linux", "linux_kernel", "6.1.0")

    assert await matching.match_vulnerabilities(session, [vuln], now=NOW) == 1

    [match] = await all_matches(session)
    assert (match.asset_id, match.match_type, match.status) == (inside.id, "cpe", "open")
    assert match.matched_on == "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:* >=5.0 <5.4.260"
    assert match.first_matched_at == NOW
    [event] = await match_events(session)
    assert (event.entity_type, event.entity_id) == ("vulnerability", "CVE-2023-5178")
    assert event.payload == {
        "cve_id": "CVE-2023-5178",
        "cvss_score": 7.5,
        "cvss_severity": "high",
        "kev": False,
        "kev_ransomware": None,
        "cwe_ids": ["CWE-416"],
        "vendors": ["linux"],
        "products": ["linux_kernel"],
        "asset_id": str(inside.id),
        "match_type": "cpe",
    }


async def test_exact_versions_unversioned_software_and_platform_entries(session):
    vuln = await make_vulnerability(session, "CVE-2024-3400", cpe_criteria=[PAN_EXACT, PAN_PLATFORM])
    exact, newer, unknown, hardware = [
        await make_asset(session, type="hostname", value=f"fw{i}.example.com") for i in range(4)
    ]
    await make_software(session, exact, "paloaltonetworks", "pan-os", "10.2.0")
    await make_software(session, newer, "paloaltonetworks", "pan-os", "10.2.1")
    await make_software(session, unknown, "paloaltonetworks", "pan-os")  # version "*"
    await make_software(session, hardware, "paloaltonetworks", "pa-220")  # only a non-vulnerable platform

    assert await matching.match_vulnerabilities(session, [vuln], now=NOW) == 2

    found = {m.asset_id: (m.match_type, m.matched_on) for m in await all_matches(session)}
    assert found == {
        exact.id: ("cpe", "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:-:*:*:*:*:*:*"),
        unknown.id: ("vendor_product", "paloaltonetworks:pan-os"),
    }


async def test_names_compare_as_canonical_tokens_and_inventory_cpes_supply_versions(session):
    vuln = await make_vulnerability(session, "CVE-2024-3400", cpe_criteria=[PAN_EXACT])
    spelled = await make_asset(session, type="hostname", value="fw-a.example.com")
    by_cpe = await make_asset(session, type="hostname", value="fw-b.example.com")
    await make_software(session, spelled, "palo_alto_networks", "panos", "10.2.0")
    await make_software(
        session, by_cpe, "paloaltonetworks", "pan-os", cpe23="cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:h1:*:*:*:*:*:*"
    )

    assert await matching.match_vulnerabilities(session, [vuln], now=NOW) == 2
    assert {m.match_type for m in await all_matches(session)} == {"cpe"}


async def test_kev_only_cves_match_on_kev_vendor_and_product(session):
    vuln = await make_vulnerability(
        session,
        "CVE-2024-3400",
        cpe_criteria=[],
        kev=True,
        kev_vendor="Palo Alto Networks",
        kev_product="PAN-OS",
    )
    firewall = await make_asset(session, type="hostname", value="edge.example.com", internet_facing=True)
    await make_software(session, firewall, "paloaltonetworks", "pan-os", "11.1.0")

    assert await matching.match_vulnerabilities(session, [vuln], now=NOW) == 1

    [match] = await all_matches(session)
    assert (match.match_type, match.matched_on) == ("vendor_product", "kev:paloaltonetworks:pan-os")
    [event] = await match_events(session)
    assert event.payload["kev"] is True and event.payload["match_type"] == "vendor_product"


async def test_cves_with_cpe_data_never_fall_back_to_kev_names(session):
    vuln = await make_vulnerability(
        session,
        "CVE-2024-3400",
        cpe_criteria=[PAN_EXACT],
        kev=True,
        kev_vendor="Palo Alto Networks",
        kev_product="PAN-OS",
    )
    patched = await make_asset(session, type="hostname", value="fw-new.example.com")
    await make_software(session, patched, "paloaltonetworks", "pan-os", "11.0.0")
    assert await matching.match_vulnerabilities(session, [vuln], now=NOW) == 0


async def test_matching_is_idempotent_and_keeps_the_analyst_status(session):
    vuln = await make_vulnerability(session, "CVE-2026-100001", cpe_criteria=[ACME_ANY])
    asset = await make_asset(session, type="application", value="Widget portal")
    await make_software(session, asset, "acme", "widget_server", "3.2")
    assert await matching.match_vulnerabilities(session, [vuln], now=NOW) == 1
    [match] = await all_matches(session)
    match.status = "mitigated"
    await session.flush()

    assert await matching.match_vulnerabilities(session, [vuln], now=NOW + dt.timedelta(days=1)) == 0

    [match] = await all_matches(session)
    assert (match.status, match.first_matched_at) == ("mitigated", NOW)
    assert len(await match_events(session)) == 1


async def test_nothing_to_match_without_inventory(session):
    vuln = await make_vulnerability(session, "CVE-2026-100002", cpe_criteria=[ACME_ANY])
    assert await matching.match_vulnerabilities(session, [vuln], now=NOW) == 0
    assert await matching.match_vulnerabilities(session, [], now=NOW) == 0


async def test_daily_rematch_covers_kev_and_recently_modified_cves(session):
    await make_vulnerability(
        session, "CVE-2026-100010", cpe_criteria=[ACME_ANY], last_modified=NOW - dt.timedelta(days=10)
    )
    await make_vulnerability(
        session, "CVE-2019-100011", cpe_criteria=[ACME_ANY], kev=True, last_modified=NOW - dt.timedelta(days=400)
    )
    await make_vulnerability(
        session, "CVE-2019-100012", cpe_criteria=[ACME_ANY], last_modified=NOW - dt.timedelta(days=400)
    )
    kev_without_nvd = await make_vulnerability(
        session, "CVE-2026-100013", cpe_criteria=[], kev=True, kev_vendor="Acme", kev_product="Widget Server"
    )
    kev_without_nvd.last_modified = None
    asset = await make_asset(session, type="application", value="Widget portal")
    await make_software(session, asset, "acme", "widget_server", "3.2")
    await session.commit()

    assert await matching.rematch_recent(now=NOW, chunk_size=2) == 3

    session.expire_all()
    matched = {m.cve_id for m in await all_matches(session)}
    assert matched == {"CVE-2026-100010", "CVE-2019-100011", "CVE-2026-100013"}
    assert await matching.rematch_recent(now=NOW) == 0
