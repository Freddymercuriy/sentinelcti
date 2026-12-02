"""Module 8 connectors under respx: rss, html (three synthetic CERT-like pages), gdelt and ransomwarelive."""

import datetime as dt
import json
import logging
import secrets
from pathlib import Path

import httpx
import pytest
import respx

from app.feeds import base
from app.feeds.base import FeedContext
from app.regional import fetch as rf
from app.regional.connector_configs import parse_source_config
from app.regional.connectors import gdelt, html, ransomwarelive, rss

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "regional"
NOW = dt.datetime(2026, 12, 2, 10, 0, tzinfo=dt.UTC)


class FakeClock:
    def __init__(self) -> None:
        self.now = 2_000_000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(round(seconds, 3))
        self.now += seconds


async def public_resolver(host: str) -> list[str]:
    return ["93.184.216.34"]


@pytest.fixture(autouse=True)
def _resolver(monkeypatch, fake_redis):
    monkeypatch.setattr(rf, "RESOLVER", public_resolver)


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
async def http():
    async with httpx.AsyncClient() as client:
        yield client


def ctx(http, source_config, *, cursor=None, api_key=None, key="example_source"):
    return FeedContext(
        source_key=key,
        cursor=cursor or {},
        api_key=api_key,
        config={},
        client=http,
        now=NOW,
        default_confidence=50,
        source_config=source_config,
    )


async def collect(connector, context):
    return [batch async for batch in connector.fetch(context)]


def test_all_open_web_connectors_register():
    base.load_plugins()
    for key in ("rss", "html", "gdelt", "ransomwarelive"):
        assert key in base.CONNECTORS
    assert base.CONNECTORS["ransomwarelive"].requires_key is True


# --------------------------------------------------------------------------- rss

RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel><title>Example news</title>
<item><title>Phishing wave in Tashkent</title><link>https://news.example/a?utm_source=rss</link>
<guid isPermaLink="false">news-1</guid><pubDate>Tue, 01 Dec 2026 08:00:00 +0000</pubDate>
<description>&lt;p&gt;Short &lt;b&gt;summary&lt;/b&gt;&lt;/p&gt;</description>
<content:encoded><![CDATA[<p>Full text with <a href="https://elsewhere.example/x">a link</a>.</p>]]></content:encoded></item>
<item><title>Older item</title><link>https://news.example/b</link><dc:date>2026-11-20T08:00:00Z</dc:date>
<description>old</description></item>
</channel></rss>"""

ATOM = b"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>Example</title>
<entry><id>tag:news.example,2026:1</id><title>Atom entry</title>
<link rel="alternate" href="https://news.example/atom-1"/><link rel="enclosure" href="https://news.example/f.mp3"/>
<updated>2026-12-01T10:00:00Z</updated><summary>Atom summary</summary></entry>
</feed>"""

RDF = b"""<?xml version="1.0"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/"
 xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel rdf:about="https://news.example/"><title>RDF</title></channel>
<item rdf:about="https://news.example/rdf-1"><title>RDF item</title><link>https://news.example/rdf-1</link>
<description>RDF text</description><dc:date>2026-12-01T07:00:00+05:00</dc:date></item>
</rdf:RDF>"""

XXE = b"""<?xml version="1.0"?>
<!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<rss version="2.0"><channel><item><title>&xxe;</title></item></channel></rss>"""

BILLION_LAUGHS = b"""<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>
<rss version="2.0"><channel><item><title>&lol2;</title></item></channel></rss>"""

RSS_CONFIG = {"url": "https://news.example/feed/"}


def test_rss_atom_and_rdf_are_parsed():
    [first, second] = rss.parse_feed(RSS)
    assert (first.external_id, first.url, first.title) == (
        "news-1",
        "https://news.example/a?utm_source=rss",
        "Phishing wave in Tashkent",
    )
    assert first.published_at == dt.datetime(2026, 12, 1, 8, 0, tzinfo=dt.UTC)
    assert "Full text" in first.text  # content:encoded wins over description; the sink strips the HTML
    assert second.external_id == "https://news.example/b" and second.published_at.day == 20

    [entry] = rss.parse_feed(ATOM)
    assert (entry.external_id, entry.url, entry.text) == (
        "tag:news.example,2026:1",
        "https://news.example/atom-1",
        "Atom summary",
    )

    [item] = rss.parse_feed(RDF)
    assert item.external_id == "https://news.example/rdf-1"
    assert item.published_at == dt.datetime(2026, 12, 1, 2, 0, tzinfo=dt.UTC)


@pytest.mark.parametrize("payload", [XXE, BILLION_LAUGHS])
def test_entity_payloads_are_rejected_by_defusedxml(payload):
    with pytest.raises(rss.FeedParseError) as err:
        rss.parse_feed(payload)
    assert "passwd" not in str(err.value)


@pytest.mark.parametrize("payload", [b"<rss><channel><item>", b"not xml at all", b"<html><body>hi</body></html>"])
def test_malformed_or_foreign_documents_fail_cleanly(payload):
    with pytest.raises(rss.FeedParseError):
        rss.parse_feed(payload)


@respx.mock
async def test_rss_happy_path_yields_reports_and_a_cursor(http, clock):
    respx.get("https://news.example/robots.txt").respond(404)
    respx.get("https://news.example/feed/").respond(
        200, content=RSS, headers={"ETag": '"abc"', "Last-Modified": "Tue, 01 Dec 2026 08:00:00 GMT"}
    )
    elsewhere = respx.get("https://elsewhere.example/x").respond(200)

    [batch] = await collect(rss.RssConnector(sleep=clock.sleep, clock=clock), ctx(http, RSS_CONFIG))

    assert [r.title for r in batch.reports] == ["Phishing wave in Tashkent", "Older item"]
    assert batch.cursor["etag"] == '"abc"' and batch.cursor["newest"].startswith("2026-12-01T08:00:00")
    assert batch.fetched == 2
    assert not elsewhere.called  # links inside content are never followed


@respx.mock
async def test_rss_skips_entries_older_than_the_cursor(http, clock):
    respx.get("https://news.example/robots.txt").respond(404)
    respx.get("https://news.example/feed/").respond(200, content=RSS)
    cursor = {"newest": "2026-11-25T00:00:00+00:00"}

    [batch] = await collect(rss.RssConnector(sleep=clock.sleep, clock=clock), ctx(http, RSS_CONFIG, cursor=cursor))

    assert [r.title for r in batch.reports] == ["Phishing wave in Tashkent"]
    assert batch.stats["skipped_old"] == 1


@respx.mock
async def test_rss_304_yields_no_reports_and_keeps_the_cursor(http, clock):
    respx.get("https://news.example/robots.txt").respond(404)
    route = respx.get("https://news.example/feed/").respond(304)
    cursor = {"etag": '"abc"', "newest": "2026-12-01T08:00:00+00:00"}

    [batch] = await collect(rss.RssConnector(sleep=clock.sleep, clock=clock), ctx(http, RSS_CONFIG, cursor=cursor))

    assert batch.reports == [] and batch.cursor == cursor and batch.stats["not_modified"] == 1
    assert route.calls.last.request.headers["if-none-match"] == '"abc"'


@respx.mock
async def test_rss_respects_the_item_cap(http, clock, settings_env):
    settings_env(regional_max_items_per_run=1)
    respx.get("https://news.example/robots.txt").respond(404)
    respx.get("https://news.example/feed/").respond(200, content=RSS)
    [batch] = await collect(rss.RssConnector(sleep=clock.sleep, clock=clock), ctx(http, RSS_CONFIG))
    assert len(batch.reports) == 1 and batch.stats["over_cap"] == 1


@respx.mock
async def test_rss_size_cap_from_the_source_config(http, clock):
    from app.core.http import ResponseTooLarge

    respx.get("https://news.example/robots.txt").respond(404)
    respx.get("https://news.example/feed/").respond(200, content=RSS + b" " * 4096)
    with pytest.raises(ResponseTooLarge):
        await collect(rss.RssConnector(sleep=clock.sleep, clock=clock), ctx(http, {**RSS_CONFIG, "max_bytes": 1024}))


@respx.mock
async def test_rss_cross_host_redirect_is_refused(http, clock):
    respx.get("https://news.example/robots.txt").respond(404)
    respx.get("https://news.example/feed/").respond(301, headers={"Location": "https://mirror.example/feed/"})
    with pytest.raises(rf.RedirectRefused):
        await collect(rss.RssConnector(sleep=clock.sleep, clock=clock), ctx(http, RSS_CONFIG))


@respx.mock
async def test_rss_robots_disallow_is_honoured(http, clock):
    respx.get("https://news.example/robots.txt").respond(200, text="User-agent: *\nDisallow: /feed/\n")
    feed = respx.get("https://news.example/feed/").respond(200, content=RSS)
    [batch] = await collect(rss.RssConnector(sleep=clock.sleep, clock=clock), ctx(http, RSS_CONFIG))
    assert batch.reports == [] and batch.stats["robots_disallowed"] == 1 and not feed.called


@respx.mock
async def test_rss_robots_5xx_fails_the_run_closed(http, clock):
    respx.get("https://news.example/robots.txt").respond(502)
    feed = respx.get("https://news.example/feed/").respond(200, content=RSS)
    with pytest.raises(rf.RobotsUnavailable):
        await collect(rss.RssConnector(sleep=clock.sleep, clock=clock), ctx(http, RSS_CONFIG))
    assert not feed.called


@respx.mock
async def test_malformed_xml_fails_the_run(http, clock):
    respx.get("https://news.example/robots.txt").respond(404)
    respx.get("https://news.example/feed/").respond(200, content=XXE)
    with pytest.raises(rss.FeedParseError):
        await collect(rss.RssConnector(sleep=clock.sleep, clock=clock), ctx(http, RSS_CONFIG))


# --------------------------------------------------------------------------- html

UZ_PROFILE = {
    "url": "https://csec-like.example/uz/news",
    "list_selector": "div.news-list",
    "item_selector": "div.news-item",
    "link_selector": "a.news-item__link",
    "title_selector": ".news-item__title",
    "date_selector": ".news-item__date",
    "summary_selector": ".news-item__text",
    "date_formats": ["%d.%m.%Y"],
}
KZ_PROFILE = {
    "url": "https://certkz-like.example/category/novosti/",
    "item_selector": "article.post",
    "link_selector": "h2.entry-title a",
    "title_selector": "h2.entry-title",
    "date_selector": "time.entry-date",
    "summary_selector": ".entry-summary",
}
KG_PROFILE = {
    "url": "https://certkg-like.example/ru/news/",
    "item_selector": "ul.news li",
    "link_selector": "a",
    "title_selector": "a",
    "date_selector": "em.date",
    "date_formats": ["%Y-%m-%d"],
}


def test_the_three_cert_profiles_validate_as_configs():
    for profile in (UZ_PROFILE, KZ_PROFILE, KG_PROFILE):
        assert parse_source_config("html", profile)["item_selector"] == profile["item_selector"]


def test_uz_like_list_page():
    items = html.parse_list((FIXTURES / "cert_uz_like.html").read_bytes(), UZ_PROFILE)
    assert [(i.url, i.title, i.published_at.date().isoformat()) for i in items] == [
        (
            "https://csec-like.example/uz/news/1001",
            "Bank mijozlariga qarshi fishing kampaniyasi aniqlandi",
            "2026-12-01",
        ),
        ("https://csec-like.example/uz/news/1000", "Yangi zaiflik haqida ogohlantirish", "2026-11-28"),
    ]  # the link to other.example is dropped
    assert items[1].text == "CVE-2026-11111 zaifligi uchun yangilanishlarni o'rnating."


def test_kz_like_list_page_reads_the_datetime_attribute():
    items = html.parse_list((FIXTURES / "cert_kz_like.html").read_bytes(), KZ_PROFILE)
    assert [i.title for i in items] == ["Волна DDoS-атак на сайты в Казахстане", "Фишинговые письма от имени банка"]
    assert items[0].published_at == dt.datetime(2026, 12, 1, 4, 15, tzinfo=dt.UTC)
    assert "hxxps://bank-secure-login[.]example[.]net/kz" in items[1].text


def test_kg_like_list_page_drops_unsafe_links():
    items = html.parse_list((FIXTURES / "cert_kg_like.html").read_bytes(), KG_PROFILE)
    assert [i.url for i in items] == [
        "https://certkg-like.example/ru/news/77/",
        "https://certkg-like.example/ru/news/76/",
    ]
    assert items[0].published_at.date() == dt.date(2026, 11, 30)


@respx.mock
async def test_html_fetches_same_host_articles_once(http, clock):
    profile = {**KG_PROFILE, "fetch_article": True, "article_selector": "div.article-body", "max_articles_per_run": 1}
    respx.get("https://certkg-like.example/robots.txt").respond(404)
    respx.get("https://certkg-like.example/ru/news/").respond(
        200, content=(FIXTURES / "cert_kg_like.html").read_bytes()
    )
    article = respx.get("https://certkg-like.example/ru/news/77/").respond(
        200, content=(FIXTURES / "cert_kg_like_article.html").read_bytes()
    )
    other = respx.get("https://certkg-like.example/ru/news/76/").respond(200, content=b"<html></html>")
    connector = html.HtmlConnector(sleep=clock.sleep, clock=clock)

    [batch] = await collect(connector, ctx(http, profile))

    assert article.called and not other.called  # max_articles_per_run = 1
    first = batch.reports[0]
    assert "Злоумышленники" in first.text and "not article text" not in first.text
    assert batch.stats["articles_fetched"] == 1 and len(batch.cursor["seen"]) == 2
    assert clock.sleeps  # the article request waited for the host interval

    [again] = await collect(connector, ctx(http, profile, cursor=batch.cursor))
    assert again.reports == [] and article.call_count == 1  # seen links are not fetched again


async def test_html_needs_a_selector_profile(http):
    with pytest.raises(rf.FetchPolicyError):
        await collect(html.HtmlConnector(), ctx(http, {"url": "https://certkg-like.example/ru/news/"}))


# --------------------------------------------------------------------------- gdelt

GDELT_CONFIG = {"query": "cyberattack OR ransomware", "countries": ["UZ", "KZ", "TI"]}
GDELT_BODY = {
    "articles": [
        {
            "url": "https://media.example/kz/1",
            "url_mobile": "",
            "title": "Хакерская атака на госпортал",
            "seendate": "20261202T081500Z",
            "socialimage": "https://media.example/img.jpg",
            "domain": "media.example",
            "language": "Russian",
            "sourcecountry": "Kazakhstan",
        },
        {"url": "", "title": "no url"},
    ]
}


def test_gdelt_query_uses_fips_sourcecountry_filters():
    assert gdelt.build_query("ransomware", ["UZ"]) == "(ransomware) sourcecountry:UZ"
    assert gdelt.build_query("a OR b", ["UZ", "TI", "TX"]) == (
        "(a OR b) (sourcecountry:UZ OR sourcecountry:TI OR sourcecountry:TX)"
    )


@respx.mock
async def test_gdelt_window_comes_from_the_cursor(http, clock):
    route = respx.get(gdelt.API_URL).respond(200, json=GDELT_BODY)
    connector = gdelt.GdeltConnector(sleep=clock.sleep, clock=clock)

    [batch] = await collect(connector, ctx(http, GDELT_CONFIG, cursor={"end": "20261202060000"}))

    params = route.calls.last.request.url.params
    assert params["mode"] == "ArtList" and params["format"] == "json" and params["sort"] == "DateDesc"
    assert (params["startdatetime"], params["enddatetime"]) == ("20261202060000", "20261202100000")
    assert params["query"] == "(cyberattack OR ransomware) (sourcecountry:UZ OR sourcecountry:KZ OR sourcecountry:TI)"
    assert params["maxrecords"] == "75"
    assert batch.cursor == {"end": "20261202100000"}
    [report] = batch.reports
    assert (report.title, report.text, report.language) == ("Хакерская атака на госпортал",) * 2 + ("ru",)
    assert report.published_at == dt.datetime(2026, 12, 2, 8, 15, tzinfo=dt.UTC)


@respx.mock
async def test_gdelt_first_run_looks_back_a_day_and_never_past_three_months(http, clock):
    route = respx.get(gdelt.API_URL).respond(200, json={})
    connector = gdelt.GdeltConnector(sleep=clock.sleep, clock=clock)

    [batch] = await collect(connector, ctx(http, GDELT_CONFIG))
    assert route.calls.last.request.url.params["startdatetime"] == "20261201100000"
    assert batch.reports == []

    await collect(connector, ctx(http, GDELT_CONFIG, cursor={"end": "20250101000000"}))
    assert route.calls.last.request.url.params["startdatetime"] == "20260904100000"  # now - 89 days


@respx.mock
async def test_gdelt_requests_are_at_least_five_seconds_apart(http, clock):
    respx.get(gdelt.API_URL).respond(200, json={})
    connector = gdelt.GdeltConnector(sleep=clock.sleep, clock=clock)
    await collect(connector, ctx(http, {**GDELT_CONFIG, "min_interval_seconds": 1}))
    await collect(connector, ctx(http, GDELT_CONFIG))
    assert clock.sleeps == [5.0]


@respx.mock
async def test_gdelt_plain_text_errors_fail_without_echoing(http, clock):
    respx.get(gdelt.API_URL).respond(200, text="Your query was too short or too long: secret-ish query text")
    with pytest.raises(gdelt.GdeltError) as err:
        await collect(gdelt.GdeltConnector(sleep=clock.sleep, clock=clock), ctx(http, GDELT_CONFIG))
    assert "secret-ish" not in str(err.value)


# --------------------------------------------------------------------------- ransomware.live

RL_CONFIG = {"countries": ["UZ"]}
VICTIM = {
    "victim": "Example Logistics LLC",
    "group": "examplegroup",
    "attackdate": "2026-11-28 00:00:00",
    "discovered": "2026-11-30 12:00:00.000000",
    "country": "UZ",
    "activity": "Transportation/Logistics",
    "website": "examplelogistics.example",
    "screenshot": "https://images.ransomware.live/screenshots/x.png",
    "infostealer": {"employees": 3, "users": 10},
    "press": None,
    "id": "RXhhbXBsZSBMb2dpc3RpY3MgTExDQGV4YW1wbGVncm91cA==",
    "permalink": "https://www.ransomware.live/id/RXhhbXBsZQ==",
    "post_url": "http://examplegroupleaks.onion/post/1",
    "description": "contact admin@victim.example, phone +998 90 123 45 67, files: passports.zip",
}
PRESS = {"title": "Logistics firm hit by cyberattack", "url": "https://media.example/news/9", "date": "2026-12-01"}


@pytest.fixture
def token():
    return "rl-" + secrets.token_hex(16)


def rl_routes(mock, *, victims_status=200, victims=None, press=None):
    victims_route = mock.get(f"{ransomwarelive.API_BASE}/victims/").respond(
        victims_status, json=victims if victims is not None else [VICTIM]
    )
    press_route = mock.get(f"{ransomwarelive.API_BASE}/press/recent").respond(200, json=press or [PRESS])
    return victims_route, press_route


async def test_ransomwarelive_maps_only_organization_level_fields(http, clock, token):
    with respx.mock as mock:
        victims_route, press_route = rl_routes(mock)
        [batch] = await collect(
            ransomwarelive.RansomwareLiveConnector(sleep=clock.sleep, clock=clock),
            ctx(http, RL_CONFIG, api_key=token, cursor={"last_run": "2026-12-01T00:00:00+00:00"}),
        )
    assert victims_route.call_count == 1 and press_route.call_count == 1
    request = victims_route.calls.last.request
    assert request.headers["x-api-key"] == token
    assert dict(request.url.params) == {"country": "UZ", "year": "2026", "month": "12"}
    assert token not in str(request.url)

    victim, press = batch.reports
    assert victim.extra == {
        "claimed_victim": "Example Logistics LLC",
        "sector": "Transportation/Logistics",
        "country": "UZ",
        "actor": "examplegroup",
        "is_claim": True,
    }
    assert victim.url == "https://www.ransomware.live/id/RXhhbXBsZQ=="
    assert "Example Logistics" not in victim.title + victim.text  # titles name the sector, not the victim
    assert victim.published_at == dt.datetime(2026, 11, 30, 12, 0, tzinfo=dt.UTC)
    dump = json.dumps([victim.__dict__, press.__dict__], default=str)
    for leaked in ("onion", "screenshot", "infostealer", "examplelogistics.example", "admin@", "+998", "passports"):
        assert leaked not in dump
    assert press.url == "https://media.example/news/9" and press.extra == {"country": "UZ", "is_claim": False}


async def test_ransomwarelive_first_run_reads_two_months(http, clock, token):
    with respx.mock as mock:
        victims_route, _ = rl_routes(mock, victims={"victims": []})
        await collect(
            ransomwarelive.RansomwareLiveConnector(sleep=clock.sleep, clock=clock), ctx(http, RL_CONFIG, api_key=token)
        )
    months = [dict(c.request.url.params)["month"] for c in victims_route.calls]
    assert months == ["11", "12"]


async def test_ransomwarelive_key_never_appears_in_errors_or_logs(http, clock, token, caplog):
    caplog.set_level(logging.DEBUG)
    with respx.mock as mock:
        mock.get(f"{ransomwarelive.API_BASE}/victims/").respond(
            401, text=f"invalid key {token}", headers={"X-Echo": token}
        )
        with pytest.raises(rf.AccessBlocked) as err:
            await collect(
                ransomwarelive.RansomwareLiveConnector(sleep=clock.sleep, clock=clock),
                ctx(http, RL_CONFIG, api_key=token),
            )
    from app.feeds.runner import sanitize_error

    assert token not in str(err.value)
    assert token not in sanitize_error(err.value, secrets=[token])
    assert token not in caplog.text


async def test_ransomwarelive_without_a_key_does_not_call_the_api(http):
    with respx.mock(assert_all_called=False) as mock, pytest.raises(ransomwarelive.MissingApiKey):
        await collect(ransomwarelive.RansomwareLiveConnector(), ctx(http, RL_CONFIG, api_key=None))
    assert not mock.calls


async def test_ransomwarelive_429_fails_cleanly(http, clock, token):
    with respx.mock as mock:
        mock.get(f"{ransomwarelive.API_BASE}/victims/").respond(429, headers={"Retry-After": "30"})
        with pytest.raises(rf.AccessBlocked):
            await collect(
                ransomwarelive.RansomwareLiveConnector(sleep=clock.sleep, clock=clock),
                ctx(http, RL_CONFIG, api_key=token),
            )


def test_ransomwarelive_ignores_non_https_or_foreign_permalinks():
    report = ransomwarelive.map_victim({**VICTIM, "permalink": "http://examplegroupleaks.onion/x"}, "UZ")
    assert report is not None and report.url is None
