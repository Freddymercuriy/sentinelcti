import copy
import datetime as dt
from decimal import Decimal

import httpx
import pytest
import respx

from app.feeds import base
from app.vulns.common import FeedFormatError
from app.vulns.nvd import (
    NVD_URL,
    NvdApiError,
    NvdConnector,
    NvdCveLookup,
    nvd_timestamp,
    parse_cve,
    select_cvss,
)
from tests.helpers.vulns_factories import load_fixture

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)
UTC = dt.UTC


def records():
    return {item["cve"]["id"]: item["cve"] for item in load_fixture("nvd_cves_page.json")["vulnerabilities"]}


def page_responder(items, calls):
    """respx side effect serving ``items`` like the NVD API (startIndex/resultsPerPage pagination)."""

    def respond(request):
        params = dict(request.url.params)
        calls.append((params, request.headers.get("apiKey")))
        start, size = int(params.get("startIndex", 0)), int(params.get("resultsPerPage", 2000))
        chunk = items[start : start + size]
        doc = copy.deepcopy(load_fixture("nvd_cves_page.json"))
        doc.update(resultsPerPage=len(chunk), startIndex=start, totalResults=len(items), vulnerabilities=chunk)
        return httpx.Response(200, json=doc)

    return respond


class Sleeps(list):
    async def __call__(self, seconds):
        self.append(seconds)


async def collect(connector, *, cursor=None, api_key=None):
    async with httpx.AsyncClient() as client:
        ctx = base.FeedContext(
            source_key="nvd",
            cursor=cursor or {},
            api_key=api_key,
            config={},
            client=client,
            now=NOW,
            default_confidence=50,
        )
        return [batch async for batch in connector.fetch(ctx)]


# ------------------------------------------------------------------ parsing


def test_parse_kev_listed_cve_with_primary_cvss_31():
    obs = parse_cve(records()["CVE-2024-3400"])
    assert obs.cve_id == "CVE-2024-3400"
    assert obs.published == dt.datetime(2024, 4, 12, 8, 15, 6, 230000, tzinfo=UTC)
    assert obs.last_modified == dt.datetime(2026, 6, 17, 7, 44, 11, 533000, tzinfo=UTC)
    assert obs.description.startswith("A command injection as a result of arbitrary file creation")
    assert "Una vulnerabilidad" not in obs.description
    assert (obs.cvss_version, obs.cvss_score, obs.cvss_severity) == ("3.1", Decimal("10.0"), "critical")
    assert obs.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert obs.cwe_ids == ("CWE-20", "CWE-77")
    assert obs.cpe_criteria[0] == {
        "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:-:*:*:*:*:*:*",
        "vulnerable": True,
    }
    assert all("matchCriteriaId" not in c for c in obs.cpe_criteria)
    assert (obs.kev, obs.kev_date_added, obs.kev_due_date) == (True, dt.date(2024, 4, 12), dt.date(2024, 4, 19))
    assert obs.kev_name == "Palo Alto Networks PAN-OS Command Injection Vulnerability"
    assert obs.kev_required_action.startswith("Apply mitigations per vendor instructions")
    assert obs.kev_vendor is None and obs.kev_product is None and obs.kev_ransomware is None
    assert obs.reference_urls and all(u.startswith("https://") for u in obs.reference_urls)


def test_cvss_40_takes_precedence_even_when_only_secondary():
    obs = parse_cve(records()["CVE-2026-1775"])
    assert (obs.cvss_version, obs.cvss_score, obs.cvss_severity) == ("4.0", Decimal("8.8"), "high")
    assert obs.cvss_vector.startswith("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:H")
    assert obs.cwe_ids == ("CWE-306",)
    assert obs.kev is None and obs.kev_date_added is None
    platform = [c for c in obs.cpe_criteria if not c["vulnerable"]]
    assert platform, "non-vulnerable platform entries are kept with vulnerable=false"


def test_version_ranges_and_escaped_cpes_are_kept_verbatim():
    obs = parse_cve(records()["CVE-2023-5178"])
    assert {
        "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
        "vulnerable": True,
        "versionStartIncluding": "5.0",
        "versionEndExcluding": "5.4.260",
    } in obs.cpe_criteria
    assert any(
        c["criteria"] == r"cpe:2.3:a:netapp:solidfire_\&_hci_management_node:-:*:*:*:*:*:*:*" for c in obs.cpe_criteria
    )


def test_older_cve_prefers_v31_over_v2_and_placeholder_cwes_are_skipped():
    old = parse_cve(records()["CVE-2006-4339"])
    assert (old.cvss_version, old.cvss_score, old.cvss_severity) == ("3.1", Decimal("9.1"), "critical")
    assert old.cwe_ids == ("CWE-347", "CWE-310")
    assert parse_cve(records()["CVE-2024-0408"]).cwe_ids == ("CWE-158",)  # NVD-CWE-Other dropped


def test_rejected_cve_without_metrics_or_configurations():
    obs = parse_cve(records()["CVE-2026-121994"])
    assert obs.description.startswith("Rejected reason:")
    assert obs.cvss_score is None and obs.cvss_version is None and obs.cvss_severity is None
    assert obs.cwe_ids is None and obs.cpe_criteria is None and obs.reference_urls is None


def test_reference_urls_are_capped_at_50():
    cve = load_fixture("nvd_cve_2021_44228.json")["vulnerabilities"][0]["cve"]
    assert len(cve["references"]) > 100
    obs = parse_cve(cve)
    assert len(obs.reference_urls) == 50 and len(set(obs.reference_urls)) == 50
    assert (obs.cvss_score, obs.kev, obs.kev_date_added) == (Decimal("10.0"), True, dt.date(2021, 12, 10))
    assert {"criteria", "vulnerable", "versionStartIncluding", "versionEndExcluding"} <= set(obs.cpe_criteria[0])


def test_select_cvss_rules():
    v2 = {
        "source": "nvd@nist.gov",
        "type": "Primary",
        "cvssData": {"version": "2.0", "vectorString": "AV:N/AC:M/Au:N/C:C/I:C/A:C", "baseScore": 9.3},
        "baseSeverity": "HIGH",
    }
    assert select_cvss({"cvssMetricV2": [v2]}) == ("2.0", Decimal("9.3"), "AV:N/AC:M/Au:N/C:C/I:C/A:C", "high")
    secondary = {"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}}
    primary = {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH"}}
    assert select_cvss({"cvssMetricV31": [secondary, primary]})[1:] == (Decimal("7.5"), None, "high")
    v30 = {"type": "Secondary", "cvssData": {"version": "3.0", "baseScore": 0.0}}
    assert select_cvss({"cvssMetricV30": [v30], "ssvcV203": [{"ssvcData": {}}]}) == (
        "3.0",
        Decimal("0.0"),
        None,
        "none",
    )
    v2_unrated = {"type": "Primary", "cvssData": {"version": "2.0", "baseScore": 7.5}}
    assert select_cvss({"cvssMetricV2": [v2_unrated]})[3] == "high"
    assert select_cvss({"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 11}}]}) is None
    assert select_cvss({}) is None


def test_nvd_timestamps_use_the_documented_extended_iso_format():
    assert nvd_timestamp(NOW) == "2026-11-25T10:00:00.000Z"
    cet = dt.timezone(dt.timedelta(hours=1))
    assert nvd_timestamp(dt.datetime(2026, 1, 2, 3, 4, 5, 678900, tzinfo=cet)) == "2026-01-02T02:04:05.678Z"


# ------------------------------------------------------------------ connector


@respx.mock
async def test_first_run_covers_the_last_7_days_in_one_page_without_a_key():
    items = load_fixture("nvd_cves_page.json")["vulnerabilities"]
    calls = []
    respx.get(NVD_URL).mock(side_effect=page_responder(items, calls))
    sleeps = Sleeps()

    batches = await collect(NvdConnector(sleep=sleeps))

    [(params, api_key)] = calls
    assert params == {
        "lastModStartDate": "2026-11-18T10:00:00.000Z",
        "lastModEndDate": "2026-11-25T10:00:00.000Z",
        "startIndex": "0",
        "resultsPerPage": "2000",
    }
    assert api_key is None and sleeps == []
    [batch] = batches
    assert batch.fetched_count == 6 and len(batch.vulnerabilities) == 6
    assert batch.cursor == {"last_mod_end": NOW.isoformat()}


@respx.mock
async def test_pages_are_paced_and_only_the_final_page_carries_the_cursor():
    items = load_fixture("nvd_cves_page.json")["vulnerabilities"]
    calls = []
    respx.get(NVD_URL).mock(side_effect=page_responder(items, calls))
    sleeps = Sleeps()

    batches = await collect(NvdConnector(sleep=sleeps, page_size=4))

    assert [p["startIndex"] for p, _ in calls] == ["0", "4"]
    assert [len(b.vulnerabilities) for b in batches] == [4, 2]
    assert [b.cursor for b in batches] == [None, {"last_mod_end": NOW.isoformat()}]
    assert sleeps == [6.0]


@respx.mock
async def test_api_key_is_sent_as_a_header_and_speeds_up_pacing():
    items = load_fixture("nvd_cves_page.json")["vulnerabilities"]
    calls = []
    respx.get(NVD_URL).mock(side_effect=page_responder(items, calls))
    sleeps = Sleeps()

    await collect(NvdConnector(sleep=sleeps, page_size=2), api_key="nvd-api-key-123")

    assert [key for _, key in calls] == ["nvd-api-key-123"] * 3
    assert all("apiKey" not in params for params, _ in calls)
    assert sleeps == [0.6, 0.6]


@respx.mock
async def test_long_gaps_are_split_into_120_day_windows_each_ending_with_its_cursor():
    calls = []
    respx.get(NVD_URL).mock(side_effect=page_responder([], calls))
    last = NOW - dt.timedelta(days=300)

    batches = await collect(NvdConnector(sleep=Sleeps()), cursor={"last_mod_end": last.isoformat()})

    window_ends = [last + dt.timedelta(days=120), last + dt.timedelta(days=240), NOW]
    starts = [last, *window_ends[:2]]
    assert [(p["lastModStartDate"], p["lastModEndDate"]) for p, _ in calls] == [
        (nvd_timestamp(s), nvd_timestamp(e)) for s, e in zip(starts, window_ends, strict=True)
    ]
    assert [b.cursor for b in batches] == [{"last_mod_end": end.isoformat()} for end in window_ends]
    assert all(b.fetched_count == 0 for b in batches)


@respx.mock
async def test_unreadable_cursor_falls_back_to_7_days_and_a_current_cursor_fetches_nothing():
    calls = []
    respx.get(NVD_URL).mock(side_effect=page_responder([], calls))
    await collect(NvdConnector(sleep=Sleeps()), cursor={"last_mod_end": "yesterday-ish"})
    assert calls[0][0]["lastModStartDate"] == "2026-11-18T10:00:00.000Z"

    calls.clear()
    assert await collect(NvdConnector(sleep=Sleeps()), cursor={"last_mod_end": NOW.isoformat()}) == []
    assert calls == []


@respx.mock
async def test_rate_limit_403_and_server_errors_are_retried():
    items = load_fixture("nvd_cves_page.json")["vulnerabilities"]
    ok = page_responder(items, [])
    responses = iter([httpx.Response(403), httpx.Response(503), None])

    def flaky(request):
        response = next(responses)
        return response if response is not None else ok(request)

    respx.get(NVD_URL).mock(side_effect=flaky)
    sleeps = Sleeps()
    batches = await collect(NvdConnector(sleep=sleeps))
    assert len(batches[0].vulnerabilities) == 6
    assert 30.0 in sleeps


@respx.mock
async def test_api_errors_carry_the_nvd_message_but_never_the_key():
    respx.get(NVD_URL).mock(return_value=httpx.Response(404, headers={"message": "Invalid apiKey"}))
    with pytest.raises(NvdApiError) as info:
        await collect(NvdConnector(sleep=Sleeps()), api_key="secret-nvd-key")
    assert str(info.value) == "NVD API returned HTTP 404: Invalid apiKey"
    assert info.value.status_code == 404


@respx.mock
@pytest.mark.parametrize(
    "body", [{"vulnerabilities": []}, {"totalResults": 3, "vulnerabilities": "x"}, ["not", "an", "object"]]
)
async def test_malformed_pages_fail(body):
    respx.get(NVD_URL).mock(return_value=httpx.Response(200, json=body))
    with pytest.raises(FeedFormatError):
        await collect(NvdConnector(sleep=Sleeps()))


@respx.mock
async def test_cve_lookup_fetches_each_cve_id_paced_without_a_cursor():
    single = load_fixture("nvd_cve_2021_44228.json")
    empty = load_fixture("nvd_empty.json")
    seen = []

    def respond(request):
        cve_id = request.url.params["cveId"]
        seen.append(cve_id)
        return httpx.Response(200, json=single if cve_id == "CVE-2021-44228" else empty)

    respx.get(NVD_URL).mock(side_effect=respond)
    sleeps = Sleeps()

    batches = await collect(NvdCveLookup(["CVE-2021-44228", "CVE-2099-0001"], sleep=sleeps))

    assert NvdCveLookup.key == "nvd"
    assert seen == ["CVE-2021-44228", "CVE-2099-0001"]
    assert sleeps == [6.0]
    assert [b.fetched_count for b in batches] == [1, 0]
    assert batches[0].vulnerabilities[0].cve_id == "CVE-2021-44228"
    assert all(b.cursor is None for b in batches)
