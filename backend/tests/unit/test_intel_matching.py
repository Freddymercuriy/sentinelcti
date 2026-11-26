"""Pure allowlist and asset matching used by the sink and the allowlist API."""

import uuid

import pytest

from app.intel.matching import AllowlistMatcher, AssetMatcher

E = {name: uuid.uuid4() for name in ("ip", "ip6", "cidr", "cidr6", "dom", "suffix", "url", "prefix", "sha", "md5")}

ALLOW = AllowlistMatcher(
    [
        (E["ip"], "ipv4", "8.8.8.8"),
        (E["ip6"], "ipv6", "2606:4700:4700::1111"),
        (E["cidr"], "cidr", "1.1.1.0/24"),
        (E["cidr6"], "cidr", "2a00:1450::/32"),
        (E["dom"], "domain", "exact.example"),
        (E["suffix"], "domain_suffix", "google.com"),
        (E["url"], "url", "https://cdn.example/lib.js"),
        (E["prefix"], "url_prefix", "https://updates.vendor.example/"),
        (E["sha"], "sha256", "a" * 64),
        (E["md5"], "md5", "b" * 32),
    ]
)


@pytest.mark.parametrize(
    ("ioc_type", "value", "entry"),
    [
        ("ipv4", "8.8.8.8", "ip"),
        ("ipv6", "2606:4700:4700::1111", "ip6"),
        ("ipv4", "1.1.1.77", "cidr"),
        ("ipv6", "2a00:1450:4001::5", "cidr6"),
        ("domain", "exact.example", "dom"),
        ("domain", "google.com", "suffix"),
        ("domain", "mail.google.com", "suffix"),
        ("url", "https://docs.google.com/forms/x", "suffix"),  # URL hosts honour domain_suffix
        ("url", "https://cdn.example/lib.js", "url"),
        ("url", "https://updates.vendor.example/v2/setup.exe", "prefix"),
        ("sha256", "a" * 64, "sha"),
        ("md5", "b" * 32, "md5"),
    ],
)
def test_allowlist_matches(ioc_type, value, entry):
    assert ALLOW.match(ioc_type, value) == [E[entry]]


@pytest.mark.parametrize(
    ("ioc_type", "value"),
    [
        ("ipv4", "8.8.4.4"),
        ("ipv4", "1.1.2.1"),
        ("ipv6", "2606:4700:4700::1001"),
        ("domain", "sub.exact.example"),  # domain entries are exact
        ("domain", "notgoogle.com"),
        ("domain", "google.com.evil.example"),
        ("url", "https://cdn.example/lib.js?x=1"),
        ("url", "https://updates.vendor.example.evil.example/x"),
        ("url", "http://8.8.8.8/x"),  # ip entries do not cover URL hosts
        ("sha1", "a" * 40),
        ("sha256", "c" * 64),
    ],
)
def test_allowlist_non_matches(ioc_type, value):
    assert ALLOW.match(ioc_type, value) == []


A = {name: uuid.uuid4() for name in ("v4", "v6", "net", "dom", "host")}

ASSETS = AssetMatcher(
    [
        (A["v4"], "ipv4", "203.0.113.10"),
        (A["v6"], "ipv6", "2001:db8::10"),
        (A["net"], "cidr", "198.51.100.0/24"),
        (A["dom"], "domain", "acme.example"),
        (A["host"], "hostname", "vpn.acme.example"),
        (uuid.uuid4(), "application", "Payroll"),
        (uuid.uuid4(), "brand", "ACME"),
    ]
)


@pytest.mark.parametrize(
    ("ioc_type", "value", "assets"),
    [
        ("ipv4", "203.0.113.10", {"v4"}),
        ("ipv6", "2001:db8::10", {"v6"}),
        ("ipv4", "198.51.100.42", {"net"}),
        ("domain", "acme.example", {"dom"}),
        ("domain", "shop.acme.example", {"dom"}),
        ("domain", "vpn.acme.example", {"dom", "host"}),
        ("domain", "x.vpn.acme.example", {"dom", "host"}),
        ("url", "https://vpn.acme.example/login", {"dom", "host"}),
        ("url", "http://198.51.100.9:8080/a", {"net"}),
        ("url", "http://[2001:db8::10]/a", {"v6"}),
    ],
)
def test_asset_matches(ioc_type, value, assets):
    assert set(ASSETS.match(ioc_type, value)) == {A[a] for a in assets}


@pytest.mark.parametrize(
    ("ioc_type", "value"),
    [
        ("domain", "notacme.example"),
        ("domain", "acme.example.evil.example"),
        ("ipv4", "203.0.113.11"),
        ("url", "https://evil.example/acme.example"),
        ("sha256", "a" * 64),
    ],
)
def test_asset_non_matches(ioc_type, value):
    assert ASSETS.match(ioc_type, value) == []
