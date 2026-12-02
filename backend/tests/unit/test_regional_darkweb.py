"""Module 8 stage 6: the onion client (Tor only), the onion connector, the onion LLM gate and the darkweb check.

No Tor and no network: ``FakeTor`` is a local SOCKS5 server on 127.0.0.1 that answers like Tor in front of one
fake onion web server. Every onion address here is an obvious placeholder ("a" * 56); none is real.
"""

import asyncio
import datetime as dt
import gzip
import hashlib
import ipaddress
import socket

import pytest
import pytest_asyncio

from app.config import get_settings
from app.core.http import ResponseTooLarge
from app.feeds.base import FeedContext
from app.regional import fetch as rf
from app.regional.connector_configs import ConfigError, check_enable, parse_source_config
from app.regional.connectors import onion as onion_mod
from app.regional.darkweb import check
from app.regional.darkweb import client as dw
from app.regional.llm import gate
from tests.helpers.fake_tor import FakeTor, closed_port, html

ONION = "a" * 56 + ".onion"
OTHER = "b" * 56 + ".onion"
BASE = f"http://{ONION}"


# --------------------------------------------------------------------------- fakes


class FakeClock:
    def __init__(self) -> None:
        self.now = 2_000_000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(round(seconds, 3))
        self.now += seconds


@pytest_asyncio.fixture
async def fake_tor():
    tor = await FakeTor().start()
    yield tor
    await tor.close()


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def no_dns(monkeypatch):
    """Record every ``getaddrinfo`` call; a host name (not an IP literal) fails like a missing resolver."""
    calls: list[str] = []
    real = socket.getaddrinfo

    def guarded(host, *args, **kwargs):
        calls.append(host.decode() if isinstance(host, bytes) else str(host))
        try:
            ipaddress.ip_address(calls[-1])
        except ValueError:
            raise socket.gaierror(socket.EAI_NONAME, "name resolution is not allowed here") from None
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guarded)
    return calls


@pytest.fixture
def no_sockets(monkeypatch):
    """Any lookup or outgoing connection fails the test and is recorded."""
    calls: list[str] = []

    def refuse(name):
        def fail(*args, **kwargs):
            calls.append(name)
            raise AssertionError(f"{name} was called")

        return fail

    monkeypatch.setattr(socket, "getaddrinfo", refuse("getaddrinfo"))
    monkeypatch.setattr(socket, "create_connection", refuse("create_connection"))
    monkeypatch.setattr(socket.socket, "connect", refuse("connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", refuse("connect_ex"))
    return calls


def client(proxy: str, clock: FakeClock, paths=("/",), **kw) -> dw.OnionClient:
    return dw.OnionClient(
        base_url=BASE, list_paths=tuple(paths), interval=10, proxy=proxy, clock=clock, sleep=clock.sleep, **kw
    )


# --------------------------------------------------------------------------- host, path and proxy policy


@pytest.mark.parametrize(
    "base_url",
    [
        "",
        "http://example.com",
        "http://127.0.0.1",
        "http://[::1]",
        "http://10.0.0.5/",
        f"http://{'a' * 16}.onion",  # v2 length
        f"http://{'a' * 55}.onion",
        f"http://{'a' * 57}.onion",
        f"http://{'a' * 55}1.onion",  # 1 is not base32
        f"http://{'A' * 56}.onion",
        f"http://www.{ONION}",
        f"https://{ONION}",
        f"socks5h://{ONION}",
        f"http://{ONION}:8080",
        f"http://user:secret@{ONION}",
        f"http://{ONION}/listing",
        f"http://{ONION}/?page=1",
        f"http://{ONION}#top",
    ],
)
def test_non_v3_hosts_are_refused_before_any_socket_or_lookup(base_url, no_sockets):
    with pytest.raises(dw.OnionPolicyError):
        dw.OnionClient(base_url=base_url, list_paths=("/",), interval=10, proxy="socks5h://127.0.0.1:9")
    assert no_sockets == []


def test_the_host_is_checked_before_the_proxy(settings_env, no_sockets):
    settings_env(darkweb_proxy_url="")
    with pytest.raises(dw.OnionPolicyError):  # not TorUnavailable: the address is refused first
        dw.OnionClient(base_url="http://example.com", list_paths=("/",), interval=10)
    with pytest.raises(dw.TorUnavailable, match="darkweb worker only"):
        dw.OnionClient(base_url=BASE, list_paths=("/",), interval=10)
    assert no_sockets == []


@pytest.mark.parametrize(
    "path", ["", "listing", "//evil.example/x", "/a b", "/a\\b", "/a#frag", "/a\nb", "/" + "a" * 200, "http://x/"]
)
def test_list_paths_are_checked(path):
    with pytest.raises(dw.OnionPolicyError):
        dw.check_list_path(path)


def test_listing_urls_stay_on_the_onion_host():
    assert dw.listing_url(ONION, "/blog?page=2") == f"http://{ONION}/blog?page=2"
    assert dw.listing_url(ONION, "/@other.example/x") == f"http://{ONION}/@other.example/x"


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "http://tor:9050",
        "socks5://tor:9050",  # local DNS
        "socks4a://tor:9050",
        "socks5h://tor",
        "socks5h://:9050",
        "socks5h://user:pw@tor:9050",
        "socks5h://tor:9050/path",
        "socks5h://tor:99999",
        "socks5h://$(TOR_SERVICE_HOST):$(TOR_SERVICE_PORT)",  # Kubernetes did not expand the service variables
    ],
)
def test_only_a_plain_socks5h_proxy_is_accepted(value):
    with pytest.raises(dw.TorUnavailable):
        dw.proxy_url(value)


def test_proxy_urls_are_normalised():
    assert dw.proxy_url("socks5h://tor:9050") == "socks5h://tor:9050"
    assert dw.proxy_url(" socks5h://10.96.0.12:9050/ ") == "socks5h://10.96.0.12:9050"


# --------------------------------------------------------------------------- the client over a fake Tor


async def test_tor_resolves_the_onion_name_and_this_process_never_looks_it_up(fake_tor, no_dns, fake_redis, clock):
    fake_tor.pages["/"] = html("<html><body>listing</body></html>", **{"set-cookie": "sid=1; Path=/"})
    fake_tor.pages["/page/2"] = html("<html><body>page 2</body></html>")

    async with client(fake_tor.url, clock, paths=("/", "/page/2")) as onion:
        assert await onion.get("/") == b"<html><body>listing</body></html>"
        assert await onion.get("/page/2") == b"<html><body>page 2</body></html>"

    assert no_dns == []  # not even for the proxy (an IP literal) and never for the onion name
    assert fake_tor.connects == [(3, ONION, 80)]  # SOCKS5 address type 3: the name goes to Tor unresolved
    (first, h1), (second, h2) = fake_tor.requests
    assert (first, second) == ("GET / HTTP/1.1", "GET /page/2 HTTP/1.1")
    assert h1["host"] == ONION and h1["user-agent"] == get_settings().darkweb_user_agent
    assert "cookie" not in h2  # Set-Cookie is never stored, so nothing is sent back
    assert clock.sleeps == [10.0]  # one request per onion host per interval
    assert onion.stats["pages"] == 2 and onion.stats["requests"] == 2
    assert ONION not in onion._slot_key  # Redis never holds the address


async def test_tor_down_fails_the_run_and_nothing_else_is_tried(fake_tor, no_dns, fake_redis, clock, monkeypatch):
    for name in ("ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "http_proxy"):
        monkeypatch.setenv(name, fake_tor.url)  # ignored: the SOCKS transport is the only route
    async with client(f"socks5h://127.0.0.1:{closed_port()}", clock) as onion:
        with pytest.raises(dw.TorUnavailable) as info:
            await onion.get("/")
    assert "never fall back" in str(info.value) and ONION not in str(info.value)
    assert fake_tor.connects == [] and no_dns == []


async def test_an_unreachable_onion_service_is_a_clean_failure(no_dns, fake_redis, clock):
    tor = await FakeTor(connect_reply=4).start()  # SOCKS5 "host unreachable"
    try:
        async with client(tor.url, clock) as onion:
            with pytest.raises(dw.OnionUnreachable) as info:
                await onion.get("/")
    finally:
        await tor.close()
    assert str(info.value) == "list path #1: Tor could not reach the onion service"
    assert tor.requests == []


async def test_only_the_listed_paths_are_ever_requested(fake_tor, fake_redis, clock):
    async with client(fake_tor.url, clock) as onion:
        with pytest.raises(dw.OnionPolicyError):
            await onion.get("/admin")
    assert fake_tor.connects == [] and fake_tor.requests == []


async def test_redirects_are_refused_and_never_followed(fake_tor, fake_redis, clock):
    fake_tor.pages["/"] = (302, {"location": f"http://{OTHER}/mirror", "content-length": "0"}, b"")
    async with client(fake_tor.url, clock) as onion:
        with pytest.raises(rf.RedirectRefused) as info:
            await onion.get("/")
    assert [line for line, _ in fake_tor.requests] == ["GET / HTTP/1.1"]
    assert fake_tor.connects == [(3, ONION, 80)] and OTHER not in str(info.value)


@pytest.mark.parametrize(
    ("status", "error"), [(403, rf.AccessBlocked), (429, rf.AccessBlocked), (503, rf.UpstreamError)]
)
async def test_error_statuses_fail_without_naming_the_site(fake_tor, fake_redis, clock, status, error):
    fake_tor.pages["/"] = (status, {"content-type": "text/html", "content-length": "2"}, b"no")
    async with client(fake_tor.url, clock) as onion:
        with pytest.raises(error) as info:
            await onion.get("/")
    assert ONION not in str(info.value) and "list path #1" in str(info.value)


@pytest.mark.parametrize(
    ("content_type", "shown"),
    [
        ("application/zip", "application/zip"),
        ("image/png", "image/png"),
        ("", "an unknown content type"),
        ("leak/" + ONION, "an unknown content type"),  # never echoed: the header is the site's text
    ],
)
async def test_only_html_is_downloaded(fake_tor, fake_redis, clock, content_type, shown):
    headers = {"content-length": "4"} | ({"content-type": content_type} if content_type else {})
    fake_tor.pages["/"] = (200, headers, b"PK\x03\x04")
    async with client(fake_tor.url, clock) as onion:
        with pytest.raises(dw.ContentRefused) as info:
            await onion.get("/")
    assert str(info.value) == f"list path #1: {shown} is not text/html; nothing else is downloaded"
    assert onion.stats["content_refused"] == 1 and onion.stats["pages"] == 0


async def test_a_declared_oversize_page_is_refused_before_its_body(fake_tor, fake_redis, clock):
    fake_tor.pages["/"] = (200, {"content-type": "text/html", "content-length": str(3 * 1024 * 1024)}, b"")
    async with client(fake_tor.url, clock) as onion:
        with pytest.raises(ResponseTooLarge):
            await onion.get("/")


async def test_the_size_cap_counts_streamed_and_decompressed_bytes(fake_tor, fake_redis, clock):
    fake_tor.pages["/"] = (200, {"content-type": "text/html"}, b"<p>" + b"x" * 5000)  # no length: until close
    bomb = gzip.compress(b"a" * (3 * 1024 * 1024))
    fake_tor.pages["/page/2"] = html(bomb, **{"content-encoding": "gzip"})
    async with client(fake_tor.url, clock, paths=("/", "/page/2"), max_bytes=1024) as onion:
        with pytest.raises(ResponseTooLarge):
            await onion.get("/")
    async with client(fake_tor.url, clock, paths=("/", "/page/2")) as onion:  # 2 MB default
        with pytest.raises(ResponseTooLarge):
            await onion.get("/page/2")
    assert len(bomb) < 10_000


async def test_the_cap_is_never_above_two_megabytes(fake_redis, clock):
    async with client("socks5h://127.0.0.1:9", clock, max_bytes=50 * 1024 * 1024) as onion:
        assert onion.max_bytes == dw.MAX_LISTING_BYTES == 2 * 1024 * 1024


# --------------------------------------------------------------------------- the connector

CONFIG = {
    "base_url": BASE,
    "list_paths": ["/", "/page/2"],
    "group": "ExampleLocker",
    "list_selector": "div.posts",
    "item_selector": "article.post",
    "victim_selector": ".victim",
    "title_selector": ".title",
    "date_selector": "time",
    "summary_selector": ".desc",
    "min_interval_seconds": 10,
}

PAGE_1 = f"""<html><head><title>blog</title><script>document.write('tracking-pixel')</script></head><body>
<nav><a href="/admin">admin</a></nav>
<div class="posts">
  <article class="post">
    <h2 class="victim">Example Logistics LLC</h2>
    <h3 class="title">Example Logistics LLC: 40 GB of contracts</h3>
    <time datetime="2026-11-30T08:00:00Z">30.11.2026</time>
    <p class="desc">Files of example logistics llc. Mail owner@logistics.example.
      <a href="/files/archive.zip">archive</a> <img src="/proof/1.png"></p>
    <script>fetch('/beacon')</script>
  </article>
  <article class="post"><h3 class="title">Untitled post</h3></article>
  <article class="post"><span>no fields</span></article>
</div>
<iframe src="http://{OTHER}/frame"></iframe>
</body></html>"""

PAGE_2 = """<div class="posts">
  <article class="post"><h2 class="victim">EXAMPLE LOGISTICS LLC</h2></article>
  <article class="post"><h2 class="victim">Sample Clinic</h2><time>2026-11-29</time></article>
</div>"""


class NoClient:
    def __getattr__(self, name):
        raise AssertionError("the onion connector must never use the shared HTTP client")


def ctx(config):
    return FeedContext(
        source_key="example_onion",
        cursor={},
        api_key=None,
        config={},
        client=NoClient(),
        now=dt.datetime(2026, 12, 2, 10, 0, tzinfo=dt.UTC),
        default_confidence=50,
        source_config=parse_source_config("onion", config),
    )


async def collect(connector, context):
    return [batch async for batch in connector.fetch(context)]


async def test_listings_become_claims_without_the_victim_in_title_or_links(fake_tor, fake_redis, clock, no_dns):
    fake_tor.pages["/"] = html(PAGE_1)
    fake_tor.pages["/page/2"] = html(PAGE_2)
    connector = onion_mod.OnionConnector(proxy=fake_tor.url, sleep=clock.sleep, clock=clock)

    batches = await collect(connector, ctx(CONFIG))

    # only the two listed pages: no link, image, iframe or script target is ever requested
    assert [line for line, _ in fake_tor.requests] == ["GET / HTTP/1.1", "GET /page/2 HTTP/1.1"]
    assert no_dns == [] and fake_tor.connects == [(3, ONION, 80)]
    assert [len(b.reports) for b in batches] == [2, 1]  # the repeated victim on page 2 is dropped
    assert batches[0].fetched == 2 and batches[0].cursor == {} and batches[0].stats == {"requests": 1, "pages": 1}
    claim, untitled, clinic = [r for b in batches for r in b.reports]

    assert claim.title == "ExampleLocker leak site claims an attack on an organisation"
    assert claim.url is None and claim.media == []
    assert claim.external_id == "onion:" + hashlib.sha256(b"example logistics llc").hexdigest()[:40]
    assert claim.extra == {"is_claim": True, "claimed_victim": "Example Logistics LLC", "actor": "ExampleLocker"}
    assert "Example Logistics" not in claim.text and "example logistics" not in claim.text
    assert "Listing title: [claimed victim]: 40 GB of contracts." in claim.text
    assert "Files of [claimed victim]." in claim.text and "This is an unverified claim." in claim.text
    assert "Listed 2026-11-30." in claim.text and claim.published_at.isoformat() == "2026-11-30T08:00:00+00:00"
    for leftover in ("tracking-pixel", "beacon", "archive.zip", "proof", OTHER, ONION):
        assert all(leftover not in r.text for r in (claim, untitled, clinic))

    assert untitled.extra == {"is_claim": True, "actor": "ExampleLocker"} and "Untitled post" in untitled.text
    assert clinic.extra["claimed_victim"] == "Sample Clinic" and clinic.published_at.date().isoformat() == "2026-11-29"
    assert claim.text != clinic.text and "Listing ref " in clinic.text  # distinct content hashes


async def test_the_item_budget_spans_all_pages(fake_tor, fake_redis, clock):
    fake_tor.pages["/"] = html(PAGE_1)
    connector = onion_mod.OnionConnector(proxy=fake_tor.url, sleep=clock.sleep, clock=clock)
    batches = await collect(connector, ctx(CONFIG | {"max_items": 1}))
    assert [len(b.reports) for b in batches] == [1] and len(fake_tor.requests) == 1


async def test_a_login_or_captcha_wall_fails_the_run_and_is_never_answered(fake_tor, fake_redis, clock):
    fake_tor.pages["/"] = html('<form action="/login"><input type="password" name="p"><button>go</button></form>')
    connector = onion_mod.OnionConnector(proxy=fake_tor.url, sleep=clock.sleep, clock=clock)
    with pytest.raises(rf.AccessBlocked):
        await collect(connector, ctx(CONFIG | {"list_paths": ["/"]}))
    assert [line for line, _ in fake_tor.requests] == ["GET / HTTP/1.1"]  # nothing submitted


async def test_an_empty_listing_page_is_not_an_error(fake_tor, fake_redis, clock):
    fake_tor.pages["/"] = html('<div class="posts"></div>')
    connector = onion_mod.OnionConnector(proxy=fake_tor.url, sleep=clock.sleep, clock=clock)
    batches = await collect(connector, ctx(CONFIG | {"list_paths": ["/"]}))
    assert [b.reports for b in batches] == [[]]


async def test_an_incomplete_profile_contacts_nothing(fake_tor, fake_redis, clock):
    connector = onion_mod.OnionConnector(proxy=fake_tor.url, sleep=clock.sleep, clock=clock)
    incomplete = {"base_url": BASE, "list_paths": ["/"], "item_selector": "article"}
    with pytest.raises(rf.FetchPolicyError, match="selector profile"):
        await collect(connector, ctx(incomplete))
    assert fake_tor.connects == []


async def test_unexpected_errors_never_carry_library_text(fake_tor, fake_redis, clock, monkeypatch):
    fake_tor.pages["/"] = html(PAGE_1)

    def broken(*args, **kwargs):
        raise RuntimeError(f"parser crashed on http://{ONION}/")

    monkeypatch.setattr(onion_mod, "parse_listing", broken)
    connector = onion_mod.OnionConnector(proxy=fake_tor.url, sleep=clock.sleep, clock=clock)
    with pytest.raises(onion_mod.OnionConnectorError) as info:
        await collect(connector, ctx(CONFIG))
    assert str(info.value) == "RuntimeError in the onion connector" and info.value.__cause__ is None


def test_the_victim_is_hidden_case_insensitively():
    assert onion_mod.hide_victim("ACME Corp data: acme corp HR", "Acme Corp") == (
        "[claimed victim] data: [claimed victim] HR"
    )
    assert onion_mod.hide_victim("a+b (c)", "a+b (c)") == "[claimed victim]"  # regex characters are literal
    assert onion_mod.hide_victim("text", "") == "text"


def test_onion_configs_need_a_profile_before_enabling():
    config = parse_source_config("onion", {"base_url": BASE, "list_paths": ["/"]})
    with pytest.raises(ConfigError, match="item_selector"):
        check_enable("onion", config)
    with pytest.raises(ConfigError, match="victim_selector or title_selector"):
        check_enable("onion", config | {"item_selector": "article"})
    check_enable("onion", config | {"item_selector": "article", "title_selector": "h3"})


@pytest.mark.parametrize(
    "change",
    [
        {"list_paths": []},
        {"list_paths": ["/"] * 2},
        {"list_paths": ["//evil.example/"]},
        {"list_paths": ["relative"]},
        {"list_paths": ["/a b"]},
        {"list_paths": [f"/{i}" for i in range(11)]},
        {"group": "<script>"},
        {"item_selector": "div[["},
        {"max_bytes": 3 * 1024 * 1024},
        {"min_interval_seconds": 1},
        {"url": BASE},  # unknown key
    ],
)
def test_onion_config_shapes_are_checked(change):
    with pytest.raises(ConfigError):
        parse_source_config("onion", {"base_url": BASE, "list_paths": ["/"]} | change)


# --------------------------------------------------------------------------- LLM gate


@pytest.mark.parametrize(
    "llm_settings",
    [
        {},
        {"enabled": True},
        {"telegram_content_allowed": True, "telegram_legal_ref": "LEGAL-1"},
        {"onion_content_allowed": True, "onion_legal_ref": "LEGAL-2"},  # no such switch exists
    ],
)
def test_the_onion_gate_has_no_override(llm_settings):
    assert gate.llm_gate("onion", llm_settings) == gate.ONION_GATE_NOTE == "onion_gate"


def test_other_connectors_keep_their_gates():
    assert gate.llm_gate("rss", {}) is None
    assert gate.llm_gate("telegram_web", {}) == "telegram_gate"
    allowed = {"telegram_content_allowed": True, "telegram_legal_ref": "LEGAL-1"}
    assert gate.llm_gate("telegram_mtproto", allowed) is None


# --------------------------------------------------------------------------- make darkweb-check


class Conn:
    def close(self):
        pass


def test_direct_tcp_and_dns_must_fail():
    def refused(*args, **kwargs):
        raise OSError("network unreachable")

    def gai_fails(*args, **kwargs):
        raise socket.gaierror(socket.EAI_AGAIN, "temporary failure")

    assert check.check_direct_tcp(connect=refused).passed is True
    assert check.check_direct_tcp(connect=lambda *a, **k: Conn()).passed is False
    assert check.check_dns(resolve=gai_fails).passed is True
    assert check.check_dns(resolve=lambda *a, **k: [("x",)]).passed is False


def test_the_clearnet_probe_asks_tor_for_the_name_itself():
    assert check.socks5_connect_request("example.com", 443) == b"\x05\x01\x00\x03\x0bexample.com\x01\xbb"


async def test_tor_must_refuse_a_clearnet_host():
    refusing = await FakeTor(connect_reply=2).start()  # "connection not allowed by ruleset"
    open_tor = await FakeTor().start()
    try:
        ok = await asyncio.to_thread(check.check_tor_refuses_clearnet, refusing.url)
        bad = await asyncio.to_thread(check.check_tor_refuses_clearnet, open_tor.url)
        down = await asyncio.to_thread(check.check_tor_refuses_clearnet, f"socks5h://127.0.0.1:{closed_port()}")
    finally:
        await refusing.close()
        await open_tor.close()
    assert ok.passed is True and refusing.connects == [(3, "example.com", 443)]
    assert bad.passed is False and "OnionTrafficOnly" in bad.detail
    assert down.passed is False and "not reachable" in down.detail
    assert check.check_tor_refuses_clearnet(None).passed is False


def test_the_check_exits_non_zero_unless_all_three_pass(monkeypatch, capsys):
    results = [check.Result("a", True, "ok"), check.Result("b", True, "ok"), check.Result("c", False, "no")]
    monkeypatch.setattr(check, "run_checks", lambda proxy: results)
    assert check.main() == 1 and "darkweb-check: FAILED" in capsys.readouterr().out
    monkeypatch.setattr(check, "run_checks", lambda proxy: results[:2])
    assert check.main() == 0 and "darkweb-check: OK" in capsys.readouterr().out
