import socket

import pytest

from app.core.ssrf import UnsafeDestination, is_public_address, validate_host_port, validate_url


def resolver(*addresses):
    async def _resolve(host: str) -> list[str]:
        return list(addresses)

    return _resolve


async def failing_resolver(host: str) -> list[str]:
    raise socket.gaierror("no such host")


@pytest.mark.parametrize(
    ("ip", "public"),
    [
        ("8.8.8.8", True),
        ("34.120.1.2", True),
        ("2001:4860:4860::8888", True),
        ("10.0.0.1", False),
        ("172.16.5.4", False),
        ("192.168.1.1", False),
        ("127.0.0.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("224.0.0.1", False),
        ("255.255.255.255", False),
        ("192.0.2.1", False),
        ("198.18.0.1", False),
        ("::1", False),
        ("fd00::1", False),
        ("fe80::1", False),
        ("::ffff:127.0.0.1", False),
        ("::ffff:8.8.8.8", True),
    ],
)
def test_is_public_address(ip, public):
    assert is_public_address(ip) is public


async def test_public_https_destination_is_allowed():
    target = await validate_url("https://hooks.slack.com/services/T/B/x", resolve=resolver("34.1.2.3"))
    assert target.host == "hooks.slack.com"
    assert target.port == 443
    assert target.addresses == ["34.1.2.3"]


async def test_plain_http_rejected_unless_allowed():
    with pytest.raises(UnsafeDestination, match="https"):
        await validate_url("http://example.com/hook", resolve=resolver("34.1.2.3"))
    target = await validate_url("http://example.com/hook", allow_http=True, resolve=resolver("34.1.2.3"))
    assert target.port == 80


@pytest.mark.parametrize("addresses", [("10.1.2.3",), ("34.1.2.3", "127.0.0.1"), ("169.254.169.254",)])
async def test_hostname_resolving_to_non_public_address_is_rejected(addresses):
    with pytest.raises(UnsafeDestination):
        await validate_url("https://attacker.example/hook", resolve=resolver(*addresses))


@pytest.mark.parametrize(
    "url",
    ["https://127.0.0.1/x", "https://[::1]/x", "https://0x7f000001/x", "https://2130706433/x", "https://localhost/x"],
)
async def test_loopback_literals_are_rejected_with_real_resolver(url):
    with pytest.raises(UnsafeDestination):
        await validate_url(url)


@pytest.mark.parametrize(
    "url", ["file:///etc/passwd", "gopher://example.com/", "ftp://example.com/", "https:///nohost", "not a url"]
)
async def test_bad_schemes_and_malformed_urls_are_rejected(url):
    with pytest.raises(UnsafeDestination):
        await validate_url(url, resolve=resolver("34.1.2.3"))


async def test_credentials_in_url_are_rejected():
    with pytest.raises(UnsafeDestination, match="credentials"):
        await validate_url("https://user:pass@example.com/", resolve=resolver("34.1.2.3"))


async def test_allowlisted_internal_host_is_permitted():
    target = await validate_url(
        "https://siem.corp.internal/ingest",
        allowed_private_hosts={"siem.corp.internal"},
        resolve=resolver("10.0.0.5"),
    )
    assert target.addresses == ["10.0.0.5"]


async def test_unresolvable_host_is_rejected():
    with pytest.raises(UnsafeDestination, match="resolve"):
        await validate_url("https://nope.invalid/", resolve=failing_resolver)


@pytest.mark.parametrize(
    "url",
    ["http://" + "a" * 56 + ".onion/", "https://" + "a" * 56 + ".ONION./feed", "https://onion/", "https://x.onion/"],
)
async def test_onion_names_are_refused_without_a_lookup(url):
    async def never(host: str) -> list[str]:
        raise AssertionError("an onion name must never reach a resolver")

    with pytest.raises(UnsafeDestination, match="never resolved") as info:
        await validate_url(url, allow_http=True, resolve=never)
    assert "a" * 56 not in str(info.value)
    with pytest.raises(UnsafeDestination, match="never resolved"):
        await validate_host_port("a" * 56 + ".onion", 443, resolve=never)


async def test_host_port_validation_for_tcp_targets():
    target = await validate_host_port("siem.example.com", 6514, resolve=resolver("34.1.2.3"))
    assert (target.host, target.port) == ("siem.example.com", 6514)
    for port in (0, 70000):
        with pytest.raises(UnsafeDestination):
            await validate_host_port("siem.example.com", port, resolve=resolver("34.1.2.3"))
    with pytest.raises(UnsafeDestination):
        await validate_host_port("siem.example.com", 514, resolve=resolver("192.168.0.10"))
