"""Indicator canonicalization: refang, IP bogon filtering, IDNA domains, URLs, hashes, tags."""

import ipaddress

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.core.canonical import InvalidValue
from app.intel.canonical import (
    InvalidIndicator,
    canonical_allowlist_value,
    canonicalize,
    defang,
    detect_hash_type,
    is_global_ip,
    normalize_tag,
    parent_domains,
    refang,
    url_host,
)

# --------------------------------------------------------------------------- refang


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("hxxp://evil[.]example/a", "http://evil.example/a"),
        ("hxxps://evil(.)example", "https://evil.example"),
        ("hXXps://evil{.}example", "https://evil.example"),
        ("evil[dot]example", "evil.example"),
        ("evil[DOT]example", "evil.example"),
        ("8.8.8[.]8", "8.8.8.8"),
        ("http[:]//evil.example", "http://evil.example"),
        ("https[://]evil.example/x", "https://evil.example/x"),
        ("hxxp[://]evil[.]example", "http://evil.example"),
        ("hxxp.example", "hxxp.example"),  # only a scheme position is refanged
    ],
)
def test_refang(raw, expected):
    assert refang(raw) == expected


# --------------------------------------------------------------------------- IP addresses


@pytest.mark.parametrize(
    ("ioc_type", "raw", "expected"),
    [
        ("ipv4", " 8.8.8.8 ", "8.8.8.8"),
        ("ipv4", "45.61.49[.]78", "45.61.49.78"),
        ("ipv6", "2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888"),
        ("ipv6", "2606:4700:4700::1111", "2606:4700:4700::1111"),
        ("ipv6", "::ffff:8.8.8.8", "::ffff:808:808"),  # mapped: the embedded v4 address is global
    ],
)
def test_global_ips_are_normalized(ioc_type, raw, expected):
    result = canonicalize(ioc_type, raw)
    assert (result.type, result.value) == (ioc_type, expected)


@pytest.mark.parametrize(
    "raw",
    [
        "10.0.0.1",  # private
        "172.16.5.4",
        "192.168.1.1",
        "127.0.0.1",  # loopback
        "169.254.10.1",  # link-local
        "224.0.0.251",  # multicast
        "240.0.0.1",  # reserved
        "100.64.0.1",  # CGNAT
        "100.127.255.254",
        "192.0.2.10",  # documentation
        "198.51.100.7",
        "203.0.113.9",
        "0.0.0.0",  # unspecified
        "255.255.255.255",
    ],
)
def test_non_global_ipv4_is_rejected(raw):
    with pytest.raises(InvalidIndicator):
        canonicalize("ipv4", raw)


@pytest.mark.parametrize(
    "raw",
    [
        "::1",
        "::",
        "fe80::1",
        "ff02::1",
        "fc00::1",
        "fd12:3456::1",
        "2001:db8::1",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
    ],
)
def test_non_global_ipv6_is_rejected(raw):
    with pytest.raises(InvalidIndicator):
        canonicalize("ipv6", raw)


@pytest.mark.parametrize(
    ("ioc_type", "raw"),
    [
        ("ipv4", "2606:4700::1111"),
        ("ipv6", "8.8.8.8"),
        ("ipv4", "999.1.1.1"),
        ("ipv4", "8.8.8.8:53"),
        ("ipv4", "010.1.1.1"),
        ("ipv6", "2606:4700::1111%eth0"),
        ("ipv4", ""),
    ],
)
def test_malformed_or_mismatched_ips_are_rejected(ioc_type, raw):
    with pytest.raises(InvalidIndicator):
        canonicalize(ioc_type, raw)


# --------------------------------------------------------------------------- domains


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM.", "example.com"),
        ("  evil[.]example  ", "evil.example"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("XN--BCHER-KVA.example", "xn--bcher-kva.example"),
        ("sub.domain.co.uk", "sub.domain.co.uk"),
        ("a-1.example", "a-1.example"),
        # Plain ASCII LDH labels may carry "--" in positions 3-4 (real CDN hosts); only IDNA labels may not.
        ("R1---SN-4G5E6NSZ.googlevideo.com", "r1---sn-4g5e6nsz.googlevideo.com"),
        ("00--0.aa", "00--0.aa"),
        ("bücher.ab--cd.example", "xn--bcher-kva.ab--cd.example"),
    ],
)
def test_domains_are_canonicalized(raw, expected):
    assert canonicalize("domain", raw).value == expected


@pytest.mark.parametrize(
    "raw",
    [
        "localhost",
        "example",
        "-bad.example",
        "bad-.example",
        "a..example",
        "1.2.3.4",
        "example.123",
        "exa mple.com",
        "foo_bar.example",
        "*.example.com",
        ("a" * 64) + ".com",
        ".".join(["abcdefghij"] * 25) + ".com",  # > 253 characters
        "",
        "xn--zz.example",  # malformed A-label
        "xn--bcher-kva\u00fc.example",
    ],
)
def test_invalid_domains_are_rejected(raw):
    with pytest.raises(InvalidIndicator):
        canonicalize("domain", raw)


# --------------------------------------------------------------------------- URLs


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HXXP://Evil.EXAMPLE:80/Path?q=1#frag", "http://evil.example/Path?q=1"),
        ("https://evil.example:443", "https://evil.example/"),
        ("https://evil.example:8443/x", "https://evil.example:8443/x"),
        ("ftp://files.evil.example:21/a.exe", "ftp://files.evil.example/a.exe"),
        ("http://[2606:4700::1111]:8080/x", "http://[2606:4700::1111]:8080/x"),
        ("http://[2606:4700:0::1111]:80/x", "http://[2606:4700::1111]/x"),
        ("http://45.61.49[.]78/razor/r4z0r.mips", "http://45.61.49.78/razor/r4z0r.mips"),
        ("http://user:secret@evil.example/x", "http://evil.example/x"),  # credentials are dropped
        ("http://bücher.example/ä", "http://xn--bcher-kva.example/ä"),
        ("https://evil.example/a?b=c&d=%2F", "https://evil.example/a?b=c&d=%2F"),
    ],
)
def test_urls_are_canonicalized(raw, expected):
    assert canonicalize("url", raw).value == expected


@pytest.mark.parametrize(
    "raw",
    [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "gopher://evil.example/",
        "http://10.0.0.1/x",
        "http://[::1]/x",
        "http://localhost/x",
        "http:///nohost",
        "http://evil.example:99999/",
        "http://evil.example:abc/",
        "http://evil.example/a b",
        "http://evil.example/\x00",
        "evil.example/no-scheme",
        "http://evil.example/" + "a" * 2048,
    ],
)
def test_invalid_urls_are_rejected(raw):
    with pytest.raises(InvalidIndicator):
        canonicalize("url", raw)


def test_url_host_helper():
    assert url_host("https://sub.evil.example:8443/x") == "sub.evil.example"
    assert url_host("http://[2606:4700::1111]/x") == "2606:4700::1111"


def test_parent_domains():
    assert parent_domains("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com", "com"]


# --------------------------------------------------------------------------- hashes


@pytest.mark.parametrize(
    ("ioc_type", "raw"),
    [
        ("md5", "7338B335AD5471CB67658F27836374F0"),
        ("sha1", "eb0e81598d8526d88cac4695a3e9360cc8fbb331"),
        ("sha256", " E167B20F1ACF48F7CE0AE33A218E2C1B300B41C012EDEDF03E7A3522A4EBE95E "),
    ],
)
def test_hashes_are_lowercased(ioc_type, raw):
    result = canonicalize(ioc_type, raw)
    assert result.value == raw.strip().lower()


@pytest.mark.parametrize(
    ("ioc_type", "raw"),
    [
        ("md5", "e167b20f1acf48f7ce0ae33a218e2c1b300b41c012ededf03e7a3522a4ebe95e"),  # sha256 length
        ("sha256", "7338b335ad5471cb67658f27836374f0"),
        ("sha1", "zz0e81598d8526d88cac4695a3e9360cc8fbb331"),
        ("md5", ""),
    ],
)
def test_wrong_hash_length_or_alphabet_is_rejected(ioc_type, raw):
    with pytest.raises(InvalidIndicator):
        canonicalize(ioc_type, raw)


def test_hash_type_is_detected_by_length():
    assert detect_hash_type("a" * 32) == "md5"
    assert detect_hash_type("A" * 40) == "sha1"
    assert detect_hash_type("b" * 64) == "sha256"
    with pytest.raises(InvalidIndicator):
        detect_hash_type("a" * 33)


# --------------------------------------------------------------------------- errors, types, tags, allowlist


def test_errors_are_typed_and_never_echo_the_input():
    secret_value = "http://10.1.2.3/very-private-path"
    with pytest.raises(InvalidIndicator) as excinfo:
        canonicalize("url", secret_value)
    assert isinstance(excinfo.value, InvalidValue)
    assert "10.1.2.3" not in str(excinfo.value)
    with pytest.raises(InvalidIndicator):
        canonicalize("email", "someone@example.com")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Mirai", "mirai"),
        ("  Cobalt Strike ", "cobalt-strike"),
        ("tlp:amber", "tlp:amber"),
        ("32-bit", "32-bit"),
        ("win.agent_tesla", "win.agent_tesla"),
        ("$$$", None),
        ("", None),
        ("x" * 80, "x" * 64),
    ],
)
def test_normalize_tag(raw, expected):
    assert normalize_tag(raw) == expected


@pytest.mark.parametrize(
    ("entry_type", "raw", "expected"),
    [
        ("cidr", "198.51.100.77/24", "198.51.100.0/24"),
        ("cidr", "2606:4700::/32", "2606:4700::/32"),
        ("domain_suffix", "Example.COM.", "example.com"),
        ("url_prefix", "HTTPS://Cdn.Example.com/static/", "https://cdn.example.com/static/"),
        ("sha256", "A" * 64, "a" * 64),
        ("ipv4", "8.8.4.4", "8.8.4.4"),
    ],
)
def test_allowlist_values_are_canonicalized_by_type(entry_type, raw, expected):
    assert canonical_allowlist_value(entry_type, raw) == expected


@pytest.mark.parametrize(
    ("entry_type", "raw"), [("cidr", "10.0.0.0/33"), ("domain_suffix", "localhost"), ("bogus", "x")]
)
def test_invalid_allowlist_values_are_rejected(entry_type, raw):
    with pytest.raises(InvalidIndicator):
        canonical_allowlist_value(entry_type, raw)


# --------------------------------------------------------------------------- properties

_label = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?", fullmatch=True)
_tld = st.from_regex(r"[a-z]{2,6}", fullmatch=True)
domains = st.builds(lambda labels, tld: ".".join([*labels, tld]), st.lists(_label, min_size=1, max_size=4), _tld)
_path = st.from_regex(r"(/[A-Za-z0-9._~%-]{0,12}){0,4}", fullmatch=True)
_query = st.one_of(st.just(""), st.from_regex(r"\?[a-z0-9]{1,6}=[A-Za-z0-9]{0,8}", fullmatch=True))
urls = st.builds(
    lambda scheme, host, port, path, query: f"{scheme}://{host}{port}{path or '/'}{query}",
    st.sampled_from(["http", "https", "ftp"]),
    domains,
    st.sampled_from(["", ":8080", ":8443"]),
    _path,
    _query,
)
public_v4 = st.ip_addresses(v=4).filter(is_global_ip).map(str)
hashes = st.one_of(
    st.from_regex(r"[0-9a-f]{32}", fullmatch=True),
    st.from_regex(r"[0-9a-f]{40}", fullmatch=True),
    st.from_regex(r"[0-9a-f]{64}", fullmatch=True),
)
TYPED = st.one_of(
    domains.map(lambda v: ("domain", v)),
    urls.map(lambda v: ("url", v)),
    public_v4.map(lambda v: ("ipv4", v)),
    hashes.map(lambda v: (detect_hash_type(v), v.upper())),
)


@settings(max_examples=300, deadline=None)
@given(TYPED)
def test_canonicalization_is_idempotent(typed):
    ioc_type, raw = typed
    once = canonicalize(ioc_type, raw)
    assert canonicalize(once.type, once.value) == once


@settings(max_examples=300, deadline=None)
@given(st.one_of(domains, urls, public_v4))
def test_refang_reverses_defang(value):
    assert defang(value) != value or "." not in value
    assert refang(defang(value)) == value


@settings(max_examples=500, deadline=None)
@given(st.ip_addresses())
def test_never_returns_a_non_global_ip(ip):
    ioc_type = "ipv4" if ip.version == 4 else "ipv6"
    try:
        result = canonicalize(ioc_type, str(ip))
    except InvalidIndicator:
        return
    parsed = ipaddress.ip_address(result.value)
    embedded = getattr(parsed, "ipv4_mapped", None) or parsed
    assert embedded.is_global
    assert not (embedded.is_private or embedded.is_loopback or embedded.is_multicast or embedded.is_reserved)
    assert embedded not in ipaddress.ip_network("100.64.0.0/10")


@settings(max_examples=200, deadline=None)
@given(st.ip_addresses(v=4).filter(lambda a: not is_global_ip(a)))
def test_non_global_addresses_never_survive_in_urls(ip):
    with pytest.raises(InvalidIndicator):
        canonicalize("url", f"http://{ip}/payload.bin")
