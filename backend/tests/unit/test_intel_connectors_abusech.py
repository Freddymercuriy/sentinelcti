"""abuse.ch connectors (URLhaus, MalwareBazaar, ThreatFox) against recorded API payloads."""

import datetime as dt
from urllib.parse import parse_qs

import httpx
import pytest
import respx

from app.core.http import OutboundHTTPError
from app.intel.connectors.common import ConnectorError
from app.intel.connectors.malwarebazaar import MalwareBazaarConnector
from app.intel.connectors.threatfox import ThreatFoxConnector
from app.intel.connectors.urlhaus import UrlhausConnector
from tests.helpers.intel_factories import API_KEY, collect, load_fixture, observations

URLHAUS = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
MB = "https://mb-api.abuse.ch/api/v1/"
TF = "https://threatfox-api.abuse.ch/api/v1/"


def utc(*args):
    return dt.datetime(*args, tzinfo=dt.UTC)


def assert_minimized(items):
    for o in items:
        text = repr(o)
        for forbidden in ("reporter", "zbetcheckin", "some_researcher", "twitter.com", "Invoice_JohnDoe", "@"):
            assert forbidden not in text, forbidden


# --------------------------------------------------------------------------- URLhaus


@respx.mock
async def test_urlhaus_maps_recent_urls():
    route = respx.get(URLHAUS).mock(return_value=httpx.Response(200, json=load_fixture("urlhaus_urls_recent.json")))
    batches = await collect(UrlhausConnector(), "urlhaus")
    request = route.calls.last.request
    assert request.headers["Auth-Key"] == API_KEY

    items = observations(batches)
    assert [o.source_ref for o in items] == ["3354101", "3354100", "3354099", "3354098"]
    first = items[0]
    assert (first.type, first.value) == ("url", "http://45.61.49.78/razor/r4z0r.mips")
    assert first.first_seen == first.last_seen == utc(2026, 11, 25, 9, 2, 5)
    assert first.threat_types == ("malware_download",)
    assert first.tags == ("elf", "mirai")
    assert first.malware_families == ("mirai",)
    assert first.ttl_seconds is None
    assert first.context == {"url_status": "online", "reference": "https://urlhaus.abuse.ch/url/3354101/"}
    offline = items[1]
    assert offline.ttl_seconds == 7 * 86400  # offline URLs expire after 7 days
    assert offline.malware_families == ("AgentTesla",)
    assert items[2].malware_families == ("Mozi",)  # 32-bit / elf / mips are not families
    assert items[3].tags == () and items[3].malware_families == ()
    assert batches[-1].cursor == {"last_id": 3354101}
    assert_minimized(items)


@respx.mock
async def test_urlhaus_skips_already_ingested_ids_and_honours_limit():
    route = respx.get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/500/").mock(
        return_value=httpx.Response(200, json=load_fixture("urlhaus_urls_recent.json"))
    )
    batches = await collect(UrlhausConnector(), "urlhaus", cursor={"last_id": 3354099}, config={"limit": 500})
    assert route.called
    assert [o.source_ref for o in observations(batches)] == ["3354101", "3354100"]
    assert batches[-1].cursor == {"last_id": 3354101}


@respx.mock
async def test_urlhaus_no_results_keeps_the_cursor():
    respx.get(URLHAUS).mock(return_value=httpx.Response(200, json={"query_status": "no_results"}))
    batches = await collect(UrlhausConnector(), "urlhaus", cursor={"last_id": 7})
    assert observations(batches) == []
    assert all(b.cursor is None for b in batches)


@respx.mock
async def test_urlhaus_requires_a_key_and_reports_errors_without_leaking_it():
    route = respx.get(URLHAUS).mock(return_value=httpx.Response(401, json={"query_status": "unknown_auth_key"}))
    with pytest.raises(ConnectorError):
        await collect(UrlhausConnector(), "urlhaus", api_key=None)
    assert not route.called
    with pytest.raises(OutboundHTTPError) as excinfo:
        await collect(UrlhausConnector(), "urlhaus")
    assert API_KEY not in str(excinfo.value)
    respx.get(URLHAUS).mock(return_value=httpx.Response(200, json={"query_status": "unknown_auth_key"}))
    with pytest.raises(ConnectorError) as excinfo:
        await collect(UrlhausConnector(), "urlhaus")
    assert "unknown_auth_key" in str(excinfo.value) and API_KEY not in str(excinfo.value)


# --------------------------------------------------------------------------- MalwareBazaar


@respx.mock
async def test_malwarebazaar_maps_recent_samples_to_sha256_with_sibling_hashes():
    route = respx.post(MB).mock(return_value=httpx.Response(200, json=load_fixture("malwarebazaar_get_recent.json")))
    batches = await collect(MalwareBazaarConnector(), "malwarebazaar")
    request = route.calls.last.request
    assert request.headers["Auth-Key"] == API_KEY
    assert parse_qs(request.content.decode()) == {"query": ["get_recent"], "selector": ["time"]}

    items = observations(batches)
    assert [o.type for o in items] == ["sha256", "sha256"]
    sample = items[0]
    assert sample.value == "e167b20f1acf48f7ce0ae33a218e2c1b300b41c012ededf03e7a3522a4ebe95e"
    assert sample.source_ref == sample.value
    assert sample.malware_families == ("RevengeRAT",)
    assert sample.tags == ("revengerat",)
    assert sample.threat_types == ("payload",)
    assert sample.first_seen == utc(2026, 11, 25, 9, 57, 1) and sample.last_seen is None
    assert sample.context == {
        "md5": "7338b335ad5471cb67658f27836374f0",
        "sha1": "eb0e81598d8526d88cac4695a3e9360cc8fbb331",
        "file_type": "exe",
        "file_type_mime": "application/x-dosexec",
        "file_size": 145408,
    }
    assert items[1].last_seen == utc(2026, 11, 25, 9, 59, 2)
    assert_minimized(items)
    cursor = batches[-1].cursor
    assert cursor == {
        "first_seen": "2026-11-25T09:57:01+00:00",
        "boundary": ["e167b20f1acf48f7ce0ae33a218e2c1b300b41c012ededf03e7a3522a4ebe95e"],
    }

    again = await collect(MalwareBazaarConnector(), "malwarebazaar", cursor=cursor)
    assert observations(again) == []


@respx.mock
async def test_malwarebazaar_no_results_and_errors():
    respx.post(MB).mock(return_value=httpx.Response(200, json={"query_status": "no_results"}))
    assert observations(await collect(MalwareBazaarConnector(), "malwarebazaar")) == []
    respx.post(MB).mock(return_value=httpx.Response(200, json={"query_status": "unknown_selector"}))
    with pytest.raises(ConnectorError):
        await collect(MalwareBazaarConnector(), "malwarebazaar")


# --------------------------------------------------------------------------- ThreatFox


@respx.mock
async def test_threatfox_maps_ioc_types():
    route = respx.post(TF).mock(return_value=httpx.Response(200, json=load_fixture("threatfox_get_iocs.json")))
    batches = await collect(ThreatFoxConnector(), "threatfox")
    request = route.calls.last.request
    assert request.headers["Auth-Key"] == API_KEY
    assert httpx.Response(200, content=request.content).json() == {"query": "get_iocs", "days": 1}

    items = observations(batches)
    assert [(o.type, o.value) for o in items] == [
        ("ipv4", "139.180.203.104"),
        ("domain", "gaga.example.com"),
        ("url", "https://cdn-files.example.org/wp-includes/load.php"),
        ("md5", "5b7e82e051ade4b14d163eea2a17bf8b"),
        ("sha256", "b325c92fa540edeb89b95dbfd4400c1cb33599c66859a87aead820e568a2ebe7"),
    ]
    c2 = items[0]
    assert c2.context["port"] == 443
    assert c2.confidence == 75
    assert c2.threat_types == ("botnet_cc",)
    assert c2.malware_families == ("Cobalt Strike",)
    assert c2.tags == ("c2", "CobaltStrike")
    assert c2.source_ref == "1625301"
    assert c2.first_seen == utc(2026, 11, 25, 6, 10, 23) and c2.last_seen is None
    assert items[1].last_seen == utc(2026, 11, 25, 7, 0, 0)
    assert items[2].confidence == 100 and items[2].threat_types == ("payload_delivery",)
    assert items[3].malware_families == ()  # "Unknown malware" is not a family
    assert batches[-1].cursor == {"last_id": 1625301}
    assert_minimized(items)


@respx.mock
async def test_threatfox_cursor_skips_known_ids():
    respx.post(TF).mock(return_value=httpx.Response(200, json=load_fixture("threatfox_get_iocs.json")))
    batches = await collect(ThreatFoxConnector(), "threatfox", cursor={"last_id": 1625299})
    assert [o.source_ref for o in observations(batches)] == ["1625301", "1625300"]


@pytest.mark.parametrize(
    ("ioc", "expected"),
    [
        ("[2a06:98c1:3120::7]:8080", ("ipv6", "2a06:98c1:3120::7", 8080)),
        ("185.220.101.42:9001", ("ipv4", "185.220.101.42", 9001)),
    ],
)
def test_threatfox_ip_port_parsing(ioc, expected):
    from app.intel.connectors.threatfox import split_ip_port

    assert split_ip_port(ioc) == expected
