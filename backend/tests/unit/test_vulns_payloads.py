import datetime as dt
import json
import uuid
from decimal import Decimal

import stix2

from app.models import Vulnerability
from app.vulns.payloads import kev_payload, vendor_product_tokens, vuln_payload
from app.vulns.stix import STIX_NAMESPACE, stix_id, stix_vulnerability

NOW = dt.datetime(2026, 11, 25, 10, 0, tzinfo=dt.UTC)
PUBLISHED = dt.datetime(2024, 4, 12, 8, 15, 6, 230000, tzinfo=dt.UTC)


def pan_os(**kw):
    values = {
        "cve_id": "CVE-2024-3400",
        "description": "A command injection vulnerability in PAN-OS GlobalProtect.",
        "published": PUBLISHED,
        "last_modified": dt.datetime(2026, 6, 17, 7, 44, 11, 533000, tzinfo=dt.UTC),
        "cvss_score": Decimal("10.0"),
        "cvss_severity": "critical",
        "kev": True,
        "kev_ransomware": "Known",
        "kev_date_added": dt.date(2024, 4, 12),
        "kev_due_date": dt.date(2024, 4, 19),
        "kev_name": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
        "kev_vendor": "Palo Alto Networks",
        "kev_product": "PAN-OS",
        "cwe_ids": ["CWE-20", "CWE-77"],
        "cpe_criteria": [
            {"criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:-:*:*:*:*:*:*", "vulnerable": True},
            {"criteria": r"cpe:2.3:a:netapp:solidfire_\&_hci_management_node:-:*:*:*:*:*:*:*", "vulnerable": True},
            {"criteria": "cpe:2.3:h:labkotec:lid-3300ip:-:*:*:*:*:*:*:*", "vulnerable": False},
            {"criteria": "not-a-cpe", "vulnerable": True},
        ],
    }
    values.update(kw)
    return Vulnerability(**values)


def test_vendor_and_product_tokens_come_from_vulnerable_cpes_and_kev_names():
    vendors, products = vendor_product_tokens(pan_os())
    assert vendors == ["netapp", "paloaltonetworks"]  # platform-only labkotec entry ignored
    assert products == ["pan-os", "solidfire__hci_management_node"]
    assert vendor_product_tokens(Vulnerability(cve_id="CVE-2024-0001")) == ([], [])
    kev_only = Vulnerability(
        cve_id="CVE-2023-4966", kev_vendor="Citrix", kev_product="NetScaler ADC and NetScaler Gateway"
    )
    assert vendor_product_tokens(kev_only) == (["citrix"], ["netscaleradcandnetscalergateway"])


def test_vuln_created_payload_follows_the_event_contract():
    payload = vuln_payload(pan_os())
    assert payload == {
        "cve_id": "CVE-2024-3400",
        "cvss_score": 10.0,
        "cvss_severity": "critical",
        "kev": True,
        "kev_ransomware": "Known",
        "cwe_ids": ["CWE-20", "CWE-77"],
        "vendors": ["netapp", "paloaltonetworks"],
        "products": ["pan-os", "solidfire__hci_management_node"],
    }
    assert isinstance(payload["cvss_score"], float)
    bare = vuln_payload(Vulnerability(cve_id="CVE-2026-0001"))
    assert (bare["cvss_score"], bare["kev"], bare["cwe_ids"]) == (None, False, [])


def test_kev_added_payload_extends_the_created_payload():
    payload = kev_payload(pan_os())
    assert payload == vuln_payload(pan_os()) | {
        "kev_date_added": "2024-04-12",
        "kev_due_date": "2024-04-19",
        "kev_name": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
    }
    json.dumps(payload)


def test_stix_vulnerability_sdo_is_deterministic_and_valid():
    obj = stix_vulnerability(pan_os(), now=NOW)
    assert obj["id"] == stix_id("CVE-2024-3400") == f"vulnerability--{uuid.uuid5(STIX_NAMESPACE, 'CVE-2024-3400')}"
    assert (obj["type"], obj["spec_version"], obj["name"]) == ("vulnerability", "2.1", "CVE-2024-3400")
    assert obj["external_references"] == [
        {"source_name": "cve", "external_id": "CVE-2024-3400"},
        {"source_name": "nvd", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3400"},
    ]
    assert obj["created"] == "2024-04-12T08:15:06.230Z" and obj["modified"] == "2026-11-25T10:00:00.000Z"
    assert obj["description"].startswith("A command injection")
    parsed = stix2.parse(obj, allow_custom=False)
    assert parsed.name == "CVE-2024-3400"
    assert stix_vulnerability(pan_os(), now=NOW) == obj


def test_stix_keeps_the_original_created_time_and_omits_an_empty_description():
    first = stix_vulnerability(pan_os(published=None, description=None), now=NOW)
    assert "description" not in first and first["created"] == first["modified"] == "2026-11-25T10:00:00.000Z"
    later = stix_vulnerability(pan_os(), now=NOW + dt.timedelta(days=1), previous=first)
    assert later["created"] == "2026-11-25T10:00:00.000Z" and later["modified"] == "2026-11-26T10:00:00.000Z"
    stix2.parse(later, allow_custom=False)
