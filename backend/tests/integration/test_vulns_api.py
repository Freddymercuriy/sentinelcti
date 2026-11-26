"""/api/v1/vulnerabilities (docs/API.md, "Vulnerabilities")."""

import datetime as dt
import uuid
from decimal import Decimal

from sqlalchemy import select

from app.models import AuditLog, VulnerabilityMatch
from tests.helpers.factories import make_asset
from tests.helpers.vulns_factories import make_match, make_vulnerability

NOW = dt.datetime.now(dt.UTC).replace(microsecond=0)  # the API's 7-day KEV window uses the real clock
SUMMARY_FIELDS = {
    "cve_id",
    "description",
    "cvss_score",
    "cvss_severity",
    "cvss_version",
    "kev",
    "kev_date_added",
    "kev_due_date",
    "kev_ransomware",
    "published",
    "last_modified",
    "open_matches",
}


async def catalogue(session):
    """Four CVEs: two NVD-dated ones, a KEV-only one without dates (NULL last_modified) and an old one."""
    log4shell = await make_vulnerability(
        session,
        "CVE-2021-44228",
        description="Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints. " * 6,
        cvss_score=Decimal("10.0"),
        cvss_severity="critical",
        kev=True,
        kev_date_added=dt.date(2021, 12, 10),
        kev_due_date=dt.date(2021, 12, 24),
        kev_ransomware="Known",
        last_modified=NOW - dt.timedelta(days=1),
    )
    pan_os = await make_vulnerability(
        session,
        "CVE-2024-3400",
        description="Command injection in the GlobalProtect feature of PAN-OS.",
        cvss_score=Decimal("10.0"),
        cvss_severity="critical",
        kev=True,
        kev_date_added=(NOW - dt.timedelta(days=2)).date(),
        last_modified=NOW - dt.timedelta(hours=1),
    )
    citrix = await make_vulnerability(
        session,
        "CVE-2023-4966",
        description="Citrix NetScaler buffer overflow (KEV short description).",
        cvss_version=None,
        cvss_score=None,
        cvss_vector=None,
        cvss_severity=None,
        published=None,
        last_modified=None,
        kev=True,
        kev_date_added=(NOW - dt.timedelta(days=20)).date(),
    )
    old = await make_vulnerability(
        session,
        "CVE-2015-3246",
        description="libuser race condition allows local privilege escalation.",
        cvss_version="2.0",
        cvss_score=Decimal("7.2"),
        cvss_severity="high",
        last_modified=NOW - dt.timedelta(days=400),
    )
    return log4shell, pan_os, citrix, old


async def test_vulnerabilities_are_listed_newest_modification_first_with_open_match_counts(make_client, session):
    log4shell, pan_os, _, _ = await catalogue(session)
    firewall = await make_asset(session, type="hostname", value="fw1.example.com", criticality=5)
    web = await make_asset(session, type="hostname", value="web1.example.com")
    await make_match(session, pan_os, firewall)
    await make_match(session, log4shell, firewall)
    await make_match(session, log4shell, web, status="mitigated")
    await session.commit()
    viewer = await make_client("viewer")

    r = await viewer.get("/api/v1/vulnerabilities")

    assert r.status_code == 200, r.text
    body = r.json()
    assert [v["cve_id"] for v in body["items"]] == ["CVE-2024-3400", "CVE-2021-44228", "CVE-2015-3246", "CVE-2023-4966"]
    assert body["next_cursor"] is None
    first = body["items"][0]
    assert set(first) == SUMMARY_FIELDS
    assert (first["cvss_score"], first["cvss_severity"], first["cvss_version"], first["kev"]) == (
        10.0,
        "critical",
        "3.1",
        True,
    )
    assert first["open_matches"] == 1 and body["items"][1]["open_matches"] == 1
    log4j = body["items"][1]
    assert len(log4j["description"]) <= 300 and log4j["description"].endswith("…")
    assert (log4j["kev_date_added"], log4j["kev_due_date"], log4j["kev_ransomware"]) == (
        "2021-12-10",
        "2021-12-24",
        "Known",
    )
    citrix = body["items"][3]
    assert (citrix["last_modified"], citrix["cvss_score"], citrix["open_matches"]) == (None, None, 0)


async def test_keyset_pages_walk_the_whole_list_including_undated_cves(make_client, session):
    await catalogue(session)
    for n in range(3):
        await make_vulnerability(session, f"CVE-2022-000{n + 1}", last_modified=None, published=None)
    await session.commit()
    viewer = await make_client("viewer")

    seen, cursor = [], None
    for _ in range(10):
        params = {"limit": 2} | ({"cursor": cursor} if cursor else {})
        body = (await viewer.get("/api/v1/vulnerabilities", params=params)).json()
        seen += [v["cve_id"] for v in body["items"]]
        cursor = body["next_cursor"]
        if cursor is None:
            break

    assert seen == [
        "CVE-2024-3400",
        "CVE-2021-44228",
        "CVE-2015-3246",
        "CVE-2023-4966",
        "CVE-2022-0003",
        "CVE-2022-0002",
        "CVE-2022-0001",
    ]
    bad = await viewer.get("/api/v1/vulnerabilities", params={"cursor": "not-a-cursor"})
    assert (bad.status_code, bad.json()["error"]["code"]) == (422, "invalid_cursor")


async def ids(client, **params):
    r = await client.get("/api/v1/vulnerabilities", params=params)
    assert r.status_code == 200, r.text
    return [v["cve_id"] for v in r.json()["items"]]


async def test_list_filters(make_client, session):
    log4shell, pan_os, _, _ = await catalogue(session)
    firewall = await make_asset(session, type="hostname", value="fw1.example.com")
    await make_match(session, pan_os, firewall)
    await make_match(session, log4shell, firewall, status="false_positive")
    await session.commit()
    analyst = await make_client("analyst")

    assert await ids(analyst, q="cve-2024-34") == ["CVE-2024-3400"]
    assert await ids(analyst, q="NETSCALER") == ["CVE-2023-4966"]
    assert await ids(analyst, q="100%") == []  # LIKE wildcards are literal
    assert await ids(analyst, kev="true") == ["CVE-2024-3400", "CVE-2021-44228", "CVE-2023-4966"]
    assert await ids(analyst, kev="false") == ["CVE-2015-3246"]
    assert await ids(analyst, min_cvss="9.5") == ["CVE-2024-3400", "CVE-2021-44228"]
    assert await ids(analyst, min_cvss="7.2") == ["CVE-2024-3400", "CVE-2021-44228", "CVE-2015-3246"]
    assert await ids(analyst, severity="high") == ["CVE-2015-3246"]
    assert await ids(analyst, severity=["high", "critical"]) == ["CVE-2024-3400", "CVE-2021-44228", "CVE-2015-3246"]
    assert await ids(analyst, matched="true") == ["CVE-2024-3400"]  # open matches only
    assert await ids(analyst, matched="false") == ["CVE-2021-44228", "CVE-2015-3246", "CVE-2023-4966"]
    since = (NOW - dt.timedelta(days=20)).date().isoformat()
    assert await ids(analyst, added_after=since) == ["CVE-2024-3400", "CVE-2023-4966"]  # KEV date, inclusive
    assert await ids(analyst, kev="true", min_cvss="9", added_after=since) == ["CVE-2024-3400"]


async def test_invalid_filters_are_rejected(make_client):
    analyst = await make_client("analyst")
    for params in (
        {"min_cvss": "11"},
        {"min_cvss": "-1"},
        {"severity": "severe"},
        {"added_after": "last week"},
        {"q": "x" * 101},
        {"limit": "0"},
        {"limit": "201"},
    ):
        r = await analyst.get("/api/v1/vulnerabilities", params=params)
        assert (r.status_code, r.json()["error"]["code"]) == (422, "validation_error"), params


async def test_stats_count_kev_entries_and_open_matches_by_risk_severity(make_client, session):
    log4shell, pan_os, citrix, old = await catalogue(session)
    firewall = await make_asset(session, type="hostname", value="fw1.example.com", criticality=5)
    lab = await make_asset(session, type="hostname", value="lab1.example.com", criticality=1)
    await make_match(session, pan_os, firewall)  # 10.0 + KEV on criticality 5: risk 100, critical
    await make_match(session, old, firewall)  # 7.2 on criticality 5: 79, high
    await make_match(session, pan_os, lab)  # 10.0 + KEV on criticality 1: 85, high
    await make_match(session, citrix, firewall)  # unknown CVSS (5.0) + KEV: 70, high
    await make_match(session, log4shell, firewall, status="mitigated")  # not open
    await session.commit()

    r = await (await make_client("viewer")).get("/api/v1/vulnerabilities/stats")

    assert r.status_code == 200, r.text
    assert r.json() == {"kev_total": 3, "kev_added_7d": 1, "open_matches": 4, "critical_open_matches": 1}


DETAIL_FIELDS = {
    "cvss_vector",
    "cwe_ids",
    "cpe_criteria",
    "reference_urls",
    "kev_required_action",
    "kev_vendor",
    "kev_product",
    "kev_name",
    "matches",
}
PAN_CPE = {"criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:-:*:*:*:*:*:*", "vulnerable": True}


async def test_detail_has_the_full_record_and_matches_with_asset_context(make_client, session):
    pan_os = await make_vulnerability(
        session,
        "CVE-2024-3400",
        description="A command injection vulnerability in PAN-OS GlobalProtect. " * 8,
        cwe_ids=["CWE-77"],
        cpe_criteria=[PAN_CPE],
        reference_urls=["https://security.paloaltonetworks.com/CVE-2024-3400"],
        kev=True,
        kev_required_action="Apply mitigations per vendor instructions.",
        kev_vendor="Palo Alto Networks",
        kev_product="PAN-OS",
        kev_name="Palo Alto Networks PAN-OS Command Injection Vulnerability",
    )
    lab = await make_asset(session, type="hostname", value="lab1.example.com", criticality=2)
    firewall = await make_asset(session, type="ipv4", value="198.51.100.7", criticality=5)
    lab_match = await make_match(session, pan_os, lab, status="mitigated", match_type="vendor_product")
    fw_match = await make_match(session, pan_os, firewall, matched_on=PAN_CPE["criteria"])
    await session.commit()
    viewer = await make_client("viewer")

    r = await viewer.get("/api/v1/vulnerabilities/cve-2024-3400")

    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == SUMMARY_FIELDS | DETAIL_FIELDS
    assert body["description"] == pan_os.description and len(body["description"]) > 300
    assert (body["cwe_ids"], body["cpe_criteria"], body["open_matches"]) == (["CWE-77"], [PAN_CPE], 1)
    assert body["reference_urls"] == ["https://security.paloaltonetworks.com/CVE-2024-3400"]
    assert (body["kev_vendor"], body["kev_product"]) == ("Palo Alto Networks", "PAN-OS")
    assert body["kev_required_action"] == "Apply mitigations per vendor instructions."
    assert body["cvss_vector"] == pan_os.cvss_vector
    first, second = body["matches"]  # most critical asset first
    assert {k: v for k, v in first.items() if k != "first_matched_at"} == {
        "id": str(fw_match.id),
        "asset_id": str(firewall.id),
        "asset_value": "198.51.100.7",
        "asset_type": "ipv4",
        "criticality": 5,
        "match_type": "cpe",
        "matched_on": PAN_CPE["criteria"],
        "status": "open",
    }
    assert dt.datetime.fromisoformat(first["first_matched_at"]) == fw_match.first_matched_at
    assert (second["id"], second["status"], second["match_type"]) == (str(lab_match.id), "mitigated", "vendor_product")


async def test_unknown_or_malformed_cve_ids(make_client):
    viewer = await make_client("viewer")
    missing = await viewer.get("/api/v1/vulnerabilities/CVE-2099-0001")
    assert (missing.status_code, missing.json()["error"]["code"]) == (404, "not_found")
    malformed = await viewer.get("/api/v1/vulnerabilities/CVE-2024-1")
    assert (malformed.status_code, malformed.json()["error"]["code"]) == (422, "validation_error")


async def test_analysts_triage_a_match_and_the_change_is_audited(make_client, session):
    pan_os = await make_vulnerability(session, "CVE-2024-3400")
    log4shell = await make_vulnerability(session, "CVE-2021-44228")
    firewall = await make_asset(session, type="hostname", value="fw1.example.com", criticality=5)
    match = await make_match(session, pan_os, firewall)
    other = await make_match(session, log4shell, firewall)
    await session.commit()
    match_id, firewall_id, other_id = match.id, firewall.id, other.id
    analyst = await make_client("analyst")
    url = f"/api/v1/vulnerabilities/CVE-2024-3400/matches/{match.id}"

    r = await analyst.patch(url, json={"status": "accepted_risk"})

    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["id"], body["status"], body["asset_value"], body["criticality"]) == (
        str(match.id),
        "accepted_risk",
        "fw1.example.com",
        5,
    )
    session.expire_all()
    assert (await session.get(VulnerabilityMatch, match_id)).status == "accepted_risk"
    [entry] = list((await session.execute(select(AuditLog).where(AuditLog.action == "vuln_match.update"))).scalars())
    assert (entry.target_type, entry.target_id, entry.actor_id) == (
        "vulnerability_match",
        str(match_id),
        str(analyst.login.user_id),
    )
    assert entry.details == {
        "cve_id": "CVE-2024-3400",
        "asset_id": str(firewall_id),
        "status": {"from": "open", "to": "accepted_risk"},
    }

    elsewhere = await analyst.patch(
        f"/api/v1/vulnerabilities/CVE-2024-3400/matches/{other_id}", json={"status": "open"}
    )
    unknown = await analyst.patch(
        f"/api/v1/vulnerabilities/CVE-2024-3400/matches/{uuid.uuid4()}", json={"status": "open"}
    )
    assert (elsewhere.status_code, unknown.status_code) == (404, 404)
    for bad in ({"status": "fixed"}, {"status": "open", "note": "x"}, {}):
        r = await analyst.patch(url, json=bad)
        assert (r.status_code, r.json()["error"]["code"]) == (422, "validation_error"), bad


async def test_viewers_read_but_cannot_triage_and_service_clients_see_nothing(make_client, session):
    pan_os = await make_vulnerability(session, "CVE-2024-3400")
    match = await make_match(session, pan_os, await make_asset(session))
    await session.commit()
    viewer, service = await make_client("viewer"), await make_client("service_reader")
    url = f"/api/v1/vulnerabilities/CVE-2024-3400/matches/{match.id}"
    assert (await viewer.patch(url, json={"status": "mitigated"})).status_code == 403
    for path in ("", "/stats", "/CVE-2024-3400"):
        assert (await service.get(f"/api/v1/vulnerabilities{path}")).status_code == 403
