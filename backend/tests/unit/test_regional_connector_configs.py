"""Per-connector source config validation (Module 8): strict shapes, SSRF-checked URLs, no secrets."""

import pytest

from app.regional.connector_configs import ConfigError, validate_source_config

PUBLIC = ["93.184.216.34"]
ONION = "http://" + "a" * 52 + "abcd.onion"


def resolver(*addresses):
    async def resolve(host):
        return list(addresses)

    return resolve


async def check(connector, config, *, resolve=None):
    return await validate_source_config(connector, config, resolve=resolve or resolver(*PUBLIC))


async def test_rss_and_html_take_a_public_https_url():
    assert await check("rss", {"url": "https://uzcert.example/feed/"}) == {"url": "https://uzcert.example/feed/"}
    html = {
        "url": "https://csec.example/uz/news",
        "list_selector": "div.news-list",
        "item_selector": "article",
        "title_selector": "h3 a",
        "link_selector": "h3 a",
        "date_selector": "time",
        "max_items": 30,
    }
    assert await check("html", html) == html
    assert await check("html", {"url": "https://csec.example/uz/news"}) == {"url": "https://csec.example/uz/news"}


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"url": "http://uzcert.example/feed/"}, "https"),
        ({"url": "https://user:pw@uzcert.example/feed/"}, "credentials"),
        ({"url": "https://uzcert.example/feed/", "extra": 1}, "extra"),
        ({}, "url"),
        ({"url": "https://" + "a" * 2050 + ".example/"}, "url"),
    ],
)
async def test_rss_rejects_bad_urls_and_unknown_keys(config, message):
    with pytest.raises(ConfigError, match=message):
        await check("rss", config)


async def test_urls_must_resolve_to_public_addresses():
    with pytest.raises(ConfigError, match="non-public"):
        await check("rss", {"url": "https://intranet.example/feed"}, resolve=resolver("10.0.0.5"))
    with pytest.raises(ConfigError, match="non-public"):
        await check("html", {"url": "https://metadata.example/"}, resolve=resolver("169.254.169.254"))


async def test_html_selectors_are_bounded_single_lines():
    with pytest.raises(ConfigError, match="item_selector"):
        await check("html", {"url": "https://csec.example/", "item_selector": "a\nb"})
    with pytest.raises(ConfigError, match="max_items"):
        await check("html", {"url": "https://csec.example/", "max_items": 0})


async def test_gdelt_uses_fips_codes_and_a_short_query():
    config = {"query": "(cyberattack OR ransomware)", "countries": ["UZ", "TI", "TX"]}
    assert await check("gdelt", config) == config
    with pytest.raises(ConfigError, match="countries"):
        await check("gdelt", {"query": "x", "countries": ["TJ"]})  # ISO, not FIPS
    with pytest.raises(ConfigError, match="query"):
        await check("gdelt", {"query": "q" * 201, "countries": ["UZ"]})
    with pytest.raises(ConfigError, match="countries"):
        await check("gdelt", {"query": "x", "countries": []})


async def test_ransomwarelive_uses_iso_codes_of_the_five_countries():
    assert await check("ransomwarelive", {"countries": ["UZ", "KZ"]}) == {"countries": ["UZ", "KZ"]}
    with pytest.raises(ConfigError, match="countries"):
        await check("ransomwarelive", {"countries": ["RU"]})
    with pytest.raises(ConfigError, match="countries"):
        await check("ransomwarelive", {"countries": ["UZ", "UZ"]})


async def test_telegram_channels_are_public_usernames():
    # core.telegram.org/method/account.updateUsername: a-z (case-insensitive), 0-9 and underscores, 5-32 characters
    assert await check("telegram_web", {"username": "example_news"}) == {"username": "example_news"}
    assert await check("telegram_web", {"username": "@example_news"}) == {"username": "example_news"}
    for bad in ("abcd", "a" * 33, "https://t.me/example", "example-news"):
        with pytest.raises(ConfigError, match="username"):
            await check("telegram_web", {"username": bad})
    with pytest.raises(ConfigError, match="extra fields"):
        await check("telegram_web", {"username": "example_news", "invite_approval_ref": "LIA-1"})
    invite = {"invite_link": "https://t.me/+AbCdEfGh1234", "invite_approval_ref": "LEGAL-2026-07"}
    assert await check("telegram_mtproto", invite) == invite
    assert await check("telegram_mtproto", {"username": "example_news"}) == {"username": "example_news"}


async def test_onion_needs_a_v3_address_and_is_never_resolved():
    async def never(host):
        raise AssertionError("onion hosts must never be resolved")

    config = {"base_url": ONION, "list_paths": ["/", "/leaks?page=1"]}
    assert await check("onion", config, resolve=never) == config
    for bad in (
        {"base_url": "https://" + "a" * 56 + ".onion", "list_paths": ["/"]},  # https
        {"base_url": "http://" + "a" * 16 + ".onion", "list_paths": ["/"]},  # v2
        {"base_url": "http://" + "1" * 56 + ".onion", "list_paths": ["/"]},  # not base32
        {"base_url": ONION + "/path", "list_paths": ["/"]},
        {"base_url": ONION, "list_paths": ["leaks"]},
        {"base_url": ONION, "list_paths": ["/p"] * 11},
        {"base_url": ONION, "list_paths": []},
    ):
        with pytest.raises(ConfigError):
            await check("onion", bad, resolve=never)


@pytest.mark.parametrize(
    "config",
    [
        {"url": "https://uzcert.example/feed/", "api_key": "x"},
        {"url": "https://uzcert.example/feed/", "headers": {"Authorization": "Bearer x"}},
        {"url": "https://uzcert.example/feed/", "password": "x"},
        {"channel": "uzcert_news", "session_token": "x"},
    ],
)
async def test_secret_looking_keys_are_refused_without_echoing_values(config):
    with pytest.raises(ConfigError) as caught:
        await check("rss" if "url" in config else "telegram_web", config)
    assert "secret" in str(caught.value) and "Bearer" not in str(caught.value)


async def test_error_messages_never_echo_the_submitted_values():
    with pytest.raises(ConfigError) as caught:
        await check("gdelt", {"query": "SUPERSECRET-VALUE " * 20, "countries": ["UZ"]})
    assert "SUPERSECRET" not in str(caught.value)


async def test_unknown_connectors_are_rejected():
    with pytest.raises(ConfigError, match="connector"):
        await check("nvd", {})
