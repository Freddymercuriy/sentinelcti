"""HIBP v3 client: domain search, subscribed domains, breach catalogue, typed errors, no key leaks."""

from __future__ import annotations

import datetime as dt
import logging

import httpx
import pytest
import respx

from app.config import get_settings
from app.exposure import hibp
from tests.helpers.exposure_factories import HIBP, HIBP_KEY, load_fixture


class Sleeps(list):
    async def __call__(self, seconds: float) -> None:
        self.append(seconds)


@pytest.fixture
def sleeps():
    return Sleeps()


@pytest.fixture
async def http():
    async with httpx.AsyncClient() as client:
        yield client


@pytest.fixture
def client(http, sleeps):
    return hibp.HibpClient(http, api_key=HIBP_KEY, sleep=sleeps)


# --------------------------------------------------------------------------- domain search


@respx.mock
async def test_breached_domain_returns_aliases_and_identifies_itself(client):
    route = respx.get(f"{HIBP}/breacheddomain/corp.example.com").respond(
        200, json=load_fixture("hibp_breacheddomain.json")
    )

    result = await client.breached_domain("corp.example.com")

    assert result == load_fixture("hibp_breacheddomain.json")
    request = route.calls.last.request
    assert request.headers["hibp-api-key"] == HIBP_KEY
    assert request.headers["user-agent"] == get_settings().user_agent


@respx.mock
async def test_breached_domain_404_means_no_breached_accounts(client):
    respx.get(f"{HIBP}/breacheddomain/clean.example.com").respond(404)

    assert await client.breached_domain("clean.example.com") == {}


@respx.mock
async def test_invalid_key_is_a_typed_error_that_never_contains_the_key(client, caplog):
    caplog.set_level(logging.DEBUG)
    respx.get(f"{HIBP}/breacheddomain/corp.example.com").respond(
        401, json={"statusCode": 401, "message": "Access denied due to invalid hibp-api-key."}
    )

    with pytest.raises(hibp.HibpInvalidKey) as excinfo:
        await client.breached_domain("corp.example.com")

    assert excinfo.value.code == "invalid_key"
    assert HIBP_KEY not in str(excinfo.value) and HIBP_KEY not in repr(excinfo.value)
    assert HIBP_KEY not in caplog.text


@respx.mock
async def test_unverified_domain_is_a_typed_error(client):
    respx.get(f"{HIBP}/breacheddomain/notmine.example.com").respond(403, text="Forbidden")

    with pytest.raises(hibp.HibpDomainNotVerified) as excinfo:
        await client.breached_domain("notmine.example.com")

    assert excinfo.value.code == "domain_not_verified"


@respx.mock
async def test_rate_limit_is_retried_after_the_retry_after_delay(client, sleeps):
    route = respx.get(f"{HIBP}/breacheddomain/corp.example.com")
    route.side_effect = [
        httpx.Response(
            429,
            headers={"retry-after": "2"},
            json={"statusCode": 429, "message": "Rate limit is exceeded. Try again in 2 seconds."},
        ),
        httpx.Response(200, json={"jane.doe": ["Adobe"]}),
    ]

    assert await client.breached_domain("corp.example.com") == {"jane.doe": ["Adobe"]}
    assert sleeps == [2.0]


@respx.mock
async def test_persistent_rate_limit_is_a_typed_error(client):
    respx.get(f"{HIBP}/breacheddomain/corp.example.com").respond(429, headers={"retry-after": "1"})

    with pytest.raises(hibp.HibpRateLimited):
        await client.breached_domain("corp.example.com")


@respx.mock
async def test_other_failures_carry_the_status_code(client):
    respx.get(f"{HIBP}/breacheddomain/corp.example.com").respond(500)

    with pytest.raises(hibp.HibpError) as excinfo:
        await client.breached_domain("corp.example.com")

    assert excinfo.value.status_code == 500 and excinfo.value.code == "hibp_error"


@respx.mock
async def test_unexpected_payload_shape_is_a_format_error(client):
    respx.get(f"{HIBP}/breacheddomain/corp.example.com").respond(200, json=["jane.doe"])

    with pytest.raises(hibp.HibpFormatError):
        await client.breached_domain("corp.example.com")


@respx.mock
async def test_non_string_breach_names_are_dropped(client):
    respx.get(f"{HIBP}/breacheddomain/corp.example.com").respond(200, json={"jane.doe": ["Adobe", 7, None]})

    assert await client.breached_domain("corp.example.com") == {"jane.doe": ["Adobe"]}


@respx.mock
async def test_domain_is_escaped_in_the_path(client):
    route = respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breacheddomain/.*").respond(404)

    await client.breached_domain("corp.example.com/../../breaches")

    assert route.calls.last.request.url.raw_path == b"/api/v3/breacheddomain/corp.example.com%2F..%2F..%2Fbreaches"


async def test_domain_search_needs_a_key(http):
    with pytest.raises(hibp.HibpInvalidKey):
        await hibp.HibpClient(http, api_key=None).breached_domain("corp.example.com")


# --------------------------------------------------------------------------- subscribed domains


@respx.mock
async def test_subscribed_domains(client):
    respx.get(f"{HIBP}/subscribeddomains").respond(200, json=load_fixture("hibp_subscribeddomains.json"))

    domains = await client.subscribed_domains()

    assert domains == [
        hibp.SubscribedDomain(
            domain_name="corp.example.com",
            pwn_count=9,
            pwn_count_excluding_spam_lists=8,
            pwn_count_excluding_spam_lists_at_last_subscription_renewal=8,
            next_subscription_renewal=dt.datetime(2027, 2, 14, 9, 30, tzinfo=dt.UTC),
        ),
        hibp.SubscribedDomain(
            domain_name="mail.example.org",
            pwn_count=None,
            pwn_count_excluding_spam_lists=None,
            pwn_count_excluding_spam_lists_at_last_subscription_renewal=None,
            next_subscription_renewal=None,
        ),
    ]


# --------------------------------------------------------------------------- breach catalogue


@respx.mock
async def test_breach_catalogue_maps_every_field_and_needs_no_key(http):
    route = respx.get(f"{HIBP}/breaches").respond(200, json=load_fixture("hibp_breaches.json"))

    breaches = await hibp.HibpClient(http, api_key=None).breaches()

    assert [b.name for b in breaches] == [
        "Adobe",
        "AlienStealerLogs",
        "AshleyMadison",
        "Gawker",
        "OnlinerSpambot",
        "Stratfor",
        "Zoosk",
    ]
    adobe = breaches[0]
    assert adobe == hibp.BreachRecord(
        name="Adobe",
        title="Adobe",
        domain="adobe.com",
        breach_date=dt.date(2013, 10, 4),
        added_date=dt.datetime(2013, 12, 4, tzinfo=dt.UTC),
        modified_date=dt.datetime(2022, 5, 15, 23, 52, 49, tzinfo=dt.UTC),
        pwn_count=152445165,
        data_classes=("Email addresses", "Password hints", "Passwords", "Usernames"),
        is_verified=True,
        is_fabricated=False,
        is_sensitive=False,
        is_retired=False,
        is_spam_list=False,
        is_malware=False,
        is_stealer_log=False,
        description=load_fixture("hibp_breach_adobe.json")["Description"],
    )
    assert "hibp-api-key" not in route.calls.last.request.headers


@respx.mock
async def test_catalogue_flags_and_empty_domains(http):
    respx.get(f"{HIBP}/breaches").respond(200, json=load_fixture("hibp_breaches.json"))

    by_name = {b.name: b for b in await hibp.HibpClient(http, api_key=None).breaches()}

    assert by_name["AlienStealerLogs"].is_stealer_log and by_name["AlienStealerLogs"].domain is None
    assert by_name["AshleyMadison"].is_sensitive
    assert by_name["OnlinerSpambot"].is_spam_list
    assert by_name["Zoosk"].is_fabricated


@respx.mock
async def test_catalogue_skips_malformed_entries(http):
    entries = [{"Title": "no name"}, {"Name": "../etc", "Title": "bad name"}, load_fixture("hibp_breach_adobe.json")]
    respx.get(f"{HIBP}/breaches").respond(200, json=entries)

    assert [b.name for b in await hibp.HibpClient(http, api_key=None).breaches()] == ["Adobe"]


@respx.mock
async def test_single_breach_by_name(client):
    respx.get(f"{HIBP}/breach/Adobe").respond(200, json=load_fixture("hibp_breach_adobe.json"))
    respx.get(f"{HIBP}/breach/NoSuchBreach").respond(404)

    adobe = await client.breach("Adobe")

    assert adobe is not None and adobe.pwn_count == 152445165
    assert await client.breach("NoSuchBreach") is None


async def test_open_client_uses_the_outbound_defaults():
    async with hibp.open_client(HIBP_KEY) as client:
        assert isinstance(client, hibp.HibpClient)
        assert client.http.follow_redirects is False
        assert client.http.headers["user-agent"] == get_settings().user_agent
