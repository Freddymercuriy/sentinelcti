import pytest

from app.vulns.cpe import compare_versions, match_key, parse_cpe23, range_text, software_version, version_matches


def test_parses_a_plain_cpe_23_formatted_string():
    cpe = parse_cpe23("cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:h1:*:*:*:*:*:*")
    assert (cpe.part, cpe.vendor, cpe.product, cpe.version, cpe.update) == (
        "o",
        "paloaltonetworks",
        "pan-os",
        "10.2.0",
        "h1",
    )
    assert cpe.target_sw == "*"


def test_unescapes_quoted_characters_without_splitting_on_escaped_colons():
    # real NVD criteria (CVE-2023-5178)
    cpe = parse_cpe23(r"cpe:2.3:a:netapp:solidfire_\&_hci_management_node:-:*:*:*:*:*:*:*")
    assert (cpe.vendor, cpe.product, cpe.version) == ("netapp", "solidfire_&_hci_management_node", "-")
    cpe = parse_cpe23(r"cpe:2.3:a:foo\:bar:big\$money_manager_2010:1.0\:beta:*:*:*:special:ipod_touch:80gb:*")
    assert (cpe.vendor, cpe.product, cpe.version) == ("foo:bar", "big$money_manager_2010", "1.0:beta")
    assert (cpe.target_sw, cpe.target_hw, cpe.other) == ("ipod_touch", "80gb", "*")
    cpe = parse_cpe23(r"cpe:2.3:a:acme:back\\slash:2.0:*:*:*:*:*:*:*")
    assert cpe.product == "back\\slash"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "cpe:/a:apache:http_server:2.4.49",  # CPE 2.2 URI binding
        "cpe:2.3:a:apache:http_server",
        "cpe:2.3:x:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*:extra",
        "cpe:2.3:a::http_server:2.4.49:*:*:*:*:*:*:*",
        None,
        42,
    ],
)
def test_invalid_cpes_are_rejected(value):
    assert parse_cpe23(value) is None


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("5.4.259", "5.4.260", -1),
        ("1.10", "1.9", 1),
        ("2.4.49", "2.4.49", 0),
        ("1.0", "1.0.0", 0),
        ("v2.1", "2.1", 0),
        ("2.0.0-beta", "2.0.0", -1),
        ("1.0rc1", "1.0", -1),
        ("10.2.9-h1", "10.2.9", 1),  # PAN-OS hotfix: not PEP 440, fallback comparator
        ("10.2.9-h1", "10.2.10", -1),
        ("10.2.9-h1", "10.2.9-h2", -1),
        ("11.1.2-h3", "11.1.2-h12", -1),
        ("1.1.1k", "1.1.1l", -1),
        ("1.1.1", "1.1.1k", -1),
        ("17.9.04", "17.9.4", 0),
    ],
)
def test_compare_versions(a, b, expected):
    assert compare_versions(a, b) == expected
    assert compare_versions(b, a) == -expected


def test_version_ranges_from_nvd_cpe_matches():
    kernel = {
        "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
        "vulnerable": True,
        "versionStartIncluding": "5.0",
        "versionEndExcluding": "5.4.260",
    }
    assert version_matches(kernel, "5.0") and version_matches(kernel, "5.4.259")
    assert not version_matches(kernel, "5.4.260") and not version_matches(kernel, "4.19.300")
    log4j = {"criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "versionEndIncluding": "2.14.1"}
    assert version_matches(log4j, "2.14.1") and not version_matches(log4j, "2.15.0")
    after = {"criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*", "versionStartExcluding": "1.0"}
    assert not version_matches(after, "1.0") and version_matches(after, "1.0.1")
    pan = {
        "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "11.1.0",
        "versionEndExcluding": "11.1.2-h3",
    }
    assert version_matches(pan, "11.1.2-h1") and not version_matches(pan, "11.1.2-h3")


def test_exact_and_open_version_criteria():
    exact = {"criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:-:*:*:*:*:*:*"}
    assert version_matches(exact, "10.2.0") and not version_matches(exact, "10.2.1")
    assert version_matches({"criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*"}, "0.1")
    assert version_matches({"criteria": "cpe:2.3:h:acme:router:-:*:*:*:*:*:*:*"}, "3.2")
    assert not version_matches({"criteria": "not a cpe"}, "1.0")


def test_match_keys_ignore_case_spacing_and_separators():
    assert match_key("Palo Alto Networks") == match_key("paloaltonetworks") == "paloaltonetworks"
    assert match_key("PAN-OS") == match_key("pan-os") == match_key("pan_os") == "panos"
    assert match_key("HTTP Server") == match_key("http_server")
    assert match_key("  ") is None and match_key("***") is None


def test_software_version_prefers_the_explicit_version_then_the_cpe():
    assert software_version("10.2.3", None) == "10.2.3"
    assert software_version(" 2.4.49 ", "cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*") == "2.4.49"
    for unversioned in ("*", "", "-", None):
        assert software_version(unversioned, None) is None
    assert software_version("*", "cpe:2.3:o:paloaltonetworks:pan-os:10.2.3:h1:*:*:*:*:*:*") == "10.2.3"
    assert software_version("*", "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*") is None
    assert software_version("*", "garbage") is None


def test_range_text_describes_nvd_ranges():
    assert range_text({"versionStartIncluding": "5.0", "versionEndExcluding": "5.4.260"}) == ">=5.0 <5.4.260"
    assert range_text({"versionStartExcluding": "1.0", "versionEndIncluding": "2.0"}) == ">1.0 <=2.0"
    assert range_text({"criteria": "cpe:2.3:a:acme:app:1.0:*:*:*:*:*:*:*"}) == ""
