"""OTX (subscribed pulses) and MISP (attributes/restSearch) connectors against recorded payloads."""

import datetime as dt
import json

import httpx
import pytest
import respx

from app.intel.connectors.common import ConnectorError
from app.intel.connectors.misp import MispConnector
from app.intel.connectors.otx import OtxConnector
from tests.helpers.intel_factories import API_KEY, FIXED_NOW, collect, load_fixture, observations

OTX = "https://otx.alienvault.com/api/v1/pulses/subscribed"
MISP_BASE = "https://misp.example.org"
MISP = f"{MISP_BASE}/attributes/restSearch"


def utc(*args):
    return dt.datetime(*args, tzinfo=dt.UTC)


def otx_pages():
    return [
        httpx.Response(200, json=load_fixture("otx_pulses_subscribed_page1.json")),
        httpx.Response(200, json=load_fixture("otx_pulses_subscribed_page2.json")),
    ]


# --------------------------------------------------------------------------- OTX


@respx.mock
async def test_otx_pages_through_subscribed_pulses():
    route = respx.get(OTX).mock(side_effect=otx_pages())
    batches = await collect(OtxConnector(), "otx", cursor={"modified_since": "2026-11-24T12:00:00"})
    params = [dict(call.request.url.params) for call in route.calls]
    assert params == [
        {"modified_since": "2026-11-24T12:00:00", "limit": "50", "page": "1"},
        {"modified_since": "2026-11-24T12:00:00", "limit": "50", "page": "2"},
    ]
    assert all(call.request.headers["X-OTX-API-KEY"] == API_KEY for call in route.calls)

    items = observations(batches)
    assert [(o.type, o.value) for o in items] == [
        ("md5", "177add288b289d43236d2dba33e65956"),
        ("sha1", "c637a9ce65083b21c834e7a68bd1bc51b412fa11"),
        ("sha256", "8849a3273e0362c45b4928375d196714224ec22cb1d2df5d029bf57349860347"),
        ("ipv4", "172.67.177.165"),
        ("ipv6", "2a06:98c1:3120::7"),
        ("domain", "pinup-casino-tr.example.com"),
        ("domain", "files.pinup-casino-tr.example.com"),  # hostname -> domain
        ("url", "hxxp://files.pinup-casino-tr.example[.]com/whirlpool.bin"),  # refanged by the sink
        ("url", "https://login-microsoftonline.example.net/common/oauth2/"),
        ("ipv4", "185.220.101.42"),
        ("ipv4", "10.20.30.40"),  # bogons are rejected by the sink, not the connector
    ]  # email, CIDR, CVE and inactive indicators are dropped
    whirlpool = items[3]
    assert whirlpool.source_ref == "6744a3f2c1d58e0f9a7b3c21"
    assert whirlpool.tlp == "clear"  # OTX "white" is TLP:CLEAR
    assert whirlpool.tags == ("cisa", "backdoor", "whirlpool", "malware")
    assert whirlpool.malware_families == ("WHIRLPOOL",)
    assert whirlpool.attack_techniques == ("T1531", "T1059", "T1566")  # tactic TA0011 dropped
    assert whirlpool.threat_types == ("botnet_cc",)  # role c2
    assert whirlpool.first_seen == whirlpool.last_seen == utc(2026, 11, 24, 23, 5, 15)
    phish = items[8]
    assert phish.tlp == "green" and phish.threat_types == ("phishing",)
    assert phish.malware_families == ("Tycoon 2FA",) and phish.attack_techniques == ("T1566.002",)
    assert items[6].threat_types == ("payload_delivery",)  # role malware_hosting
    assert items[9].tlp == "amber" and items[9].threat_types == ("botnet_cc",)
    for o in items:
        text = repr(o)
        assert "@" not in text and "SampleUser" not in text and "analyst" not in text and "is__elf" not in text

    assert [b.cursor for b in batches[:-1]] == [None] * (len(batches) - 1)
    assert batches[-1].cursor == {"modified_since": "2026-11-25T09:43:18.855000"}


@respx.mock
async def test_otx_first_run_looks_back_one_day_and_respects_max_pages():
    route = respx.get(OTX).mock(side_effect=otx_pages())
    batches = await collect(OtxConnector(), "otx", config={"max_pages": 1})
    assert route.call_count == 1
    assert route.calls[0].request.url.params["modified_since"] == (FIXED_NOW - dt.timedelta(days=1)).strftime(
        "%Y-%m-%dT%H:%M:%S"
    )
    assert batches[-1].cursor == {"modified_since": "2026-11-25T09:43:18.855000"}


@respx.mock
async def test_otx_without_new_pulses_keeps_the_cursor():
    respx.get(OTX).mock(return_value=httpx.Response(200, json={"results": [], "count": 0, "next": None}))
    batches = await collect(OtxConnector(), "otx", cursor={"modified_since": "2026-11-25T00:00:00"})
    assert observations(batches) == [] and all(b.cursor is None for b in batches)


async def test_otx_requires_a_key():
    with pytest.raises(ConnectorError):
        await collect(OtxConnector(), "otx", api_key=None)


# --------------------------------------------------------------------------- MISP


async def public_resolver(host):
    return ["93.184.216.34"]


async def private_resolver(host):
    return ["10.0.0.5"]


def misp_response(attributes):
    return httpx.Response(200, json={"response": {"Attribute": attributes}})


@respx.mock
async def test_misp_rest_search_request_and_mapping():
    attributes = load_fixture("misp_attributes_restsearch.json")["response"]["Attribute"]
    route = respx.post(MISP).mock(return_value=misp_response(attributes))
    batches = await collect(MispConnector(resolve=public_resolver), "misp", config={"base_url": MISP_BASE})
    request = route.calls.last.request
    assert request.headers["Authorization"] == API_KEY
    assert request.headers["Accept"] == "application/json"
    assert json.loads(request.content) == {
        "returnFormat": "json",
        "to_ids": True,
        "timestamp": "1d",
        "limit": 500,
        "page": 1,
        "includeEventTags": True,
    }

    items = observations(batches)
    assert [(o.type, o.value) for o in items] == [
        ("ipv4", "185.225.74.12"),
        ("ipv4", "45.142.212.61"),
        ("domain", "secure-docs.example.net"),
        ("ipv4", "91.92.240.17"),
        ("url", "https://secure-docs.example.net/view/statement.html"),
        ("sha256", "cca1a1f85ee5c99d124bd9df98342eae40343b8757838bb7f1e1385fe8b836d8"),
    ]  # email-src, AS and the tlp:red attribute are not emitted
    c2 = items[0]
    assert c2.tlp == "green" and c2.source_ref == "a3c1b2d4-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
    assert c2.malware_families == ("Emotet",) and c2.attack_techniques == ("T1071",)
    assert c2.first_seen == c2.last_seen == utc(2026, 11, 25, 9, 0)
    assert items[1].context["port"] == 8443
    assert items[1].first_seen == utc(2026, 11, 24, 21, 0) and items[1].last_seen == utc(2026, 11, 25, 8, 0)
    assert items[2].tlp == "amber" and items[2].tags == ("phishing",)  # machine tags with values are not copied
    assert items[4].threat_types == ("payload_delivery",)
    assert items[5].tlp == "clear"
    for o in items:
        text = repr(o)
        assert "Jane" not in text and "@" not in text and "Payroll_Hans" not in text and "Mueller" not in text
    assert batches[-1].cursor == {"timestamp": 1795597200}


@respx.mock
async def test_misp_tlp_red_only_when_allowed_and_cursor_is_used():
    attributes = load_fixture("misp_attributes_restsearch.json")["response"]["Attribute"]
    route = respx.post(MISP).mock(return_value=misp_response(attributes))
    batches = await collect(
        MispConnector(resolve=public_resolver),
        "misp",
        config={"base_url": MISP_BASE, "allow_tlp_red": True},
        cursor={"timestamp": 1795500000},
    )
    assert json.loads(route.calls.last.request.content)["timestamp"] == "1795500000"
    red = [o for o in observations(batches) if o.tlp == "red"]
    assert [(o.type, o.value) for o in red] == [("domain", "beacon.red-team-infra.example.com")]


@respx.mock
async def test_misp_paginates_until_a_short_page():
    attributes = load_fixture("misp_attributes_restsearch.json")["response"]["Attribute"]
    route = respx.post(MISP).mock(
        side_effect=[misp_response(attributes[:3]), misp_response(attributes[3:6]), misp_response(attributes[6:])]
    )
    batches = await collect(
        MispConnector(resolve=public_resolver), "misp", config={"base_url": MISP_BASE, "page_size": 3}
    )
    assert [json.loads(c.request.content)["page"] for c in route.calls] == [1, 2, 3]
    assert len(observations(batches)) == 6
    assert batches[-1].cursor == {"timestamp": 1795597200}


@pytest.mark.parametrize(
    ("config", "resolver"),
    [
        ({}, public_resolver),
        ({"base_url": "http://misp.example.org"}, public_resolver),
        ({"base_url": "https://user:pw@misp.example.org"}, public_resolver),
        ({"base_url": MISP_BASE}, private_resolver),
    ],
)
@respx.mock
async def test_misp_base_url_must_pass_the_ssrf_guard(config, resolver):
    route = respx.post(url__regex=r".*").mock(return_value=misp_response([]))
    with pytest.raises(ConnectorError):
        await collect(MispConnector(resolve=resolver), "misp", config=config)
    assert not route.called


@respx.mock
async def test_misp_empty_response_shapes():
    respx.post(MISP).mock(return_value=httpx.Response(200, json={"response": []}))
    batches = await collect(MispConnector(resolve=public_resolver), "misp", config={"base_url": MISP_BASE})
    assert observations(batches) == [] and all(b.cursor is None for b in batches)


def test_plugins_register_connectors_and_the_indicator_sink(monkeypatch):
    from app.feeds import base
    from app.intel.sink import indicator_sink

    monkeypatch.setattr(base, "_plugins_loaded", False)
    base.load_plugins()
    assert {"urlhaus", "malwarebazaar", "threatfox", "otx", "misp"} <= set(base.CONNECTORS)
    assert base.SINKS["indicator"] is indicator_sink
    assert base.CONNECTORS["misp"] is MispConnector
