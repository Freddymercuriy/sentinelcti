"""``app.regional.fetch``: host pinning, robots.txt, per-host spacing, conditional GET, caps and no bypassing."""

import httpx
import pytest
import respx

from app.core.http import ResponseTooLarge
from app.regional import fetch as rf

HOST = "news.example"
BASE = f"https://{HOST}"


class FakeClock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(round(seconds, 3))
        self.now += seconds


async def public_resolver(host: str) -> list[str]:
    return ["93.184.216.34"]


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture(autouse=True)
def _resolver(monkeypatch):
    monkeypatch.setattr(rf, "RESOLVER", public_resolver)


@pytest.fixture
async def http():
    async with httpx.AsyncClient() as client:
        yield client


def make(http, fake_redis, clock, *, hosts=(HOST,), robots=True, interval=5.0, max_bytes=2 * 1024 * 1024):
    return rf.SourceFetcher(
        client=http,
        source_key="example_rss",
        allowed_hosts=frozenset(hosts),
        interval=interval,
        max_bytes=max_bytes,
        check_robots=robots,
        clock=clock,
        sleep=clock.sleep,
        redis=fake_redis,
    )


@respx.mock
async def test_happy_path_sends_the_generic_user_agent_and_conditional_headers(http, fake_redis, clock):
    respx.get(f"{BASE}/robots.txt").respond(404)
    route = respx.get(f"{BASE}/feed").respond(200, content=b"<rss/>", headers={"ETag": '"v2"'})

    response = await make(http, fake_redis, clock).get(f"{BASE}/feed", etag='"v1"', last_modified="Mon, 01 Dec 2026")

    assert response is not None and response.status_code == 200 and response.etag == '"v2"'
    sent = route.calls.last.request.headers
    assert sent["if-none-match"] == '"v1"' and sent["if-modified-since"] == "Mon, 01 Dec 2026"
    assert sent["user-agent"].startswith("SentinelCTI-RegionalFeed/")
    assert "cookie" not in sent


@respx.mock
async def test_304_is_returned_as_not_modified_and_counted(http, fake_redis, clock):
    respx.get(f"{BASE}/robots.txt").respond(404)
    respx.get(f"{BASE}/feed").respond(304)
    fetcher = make(http, fake_redis, clock)

    response = await fetcher.get(f"{BASE}/feed", etag='"v1"')

    assert response is not None and response.not_modified
    assert fetcher.stats["not_modified"] == 1


@pytest.mark.parametrize(
    "url",
    [
        "https://other.example/feed",  # not registered for the source
        "http://news.example/feed",  # plain http
        "https://user:pw@news.example/feed",  # credentials
        "https://news.example:8443/feed",  # non-default port
    ],
)
async def test_only_registered_https_hosts_are_fetched(http, fake_redis, clock, url):
    with respx.mock(assert_all_called=False) as mock, pytest.raises(rf.HostNotAllowed):
        await make(http, fake_redis, clock).get(url)
    assert not mock.calls


async def test_a_host_resolving_to_a_private_address_is_refused(http, fake_redis, clock, monkeypatch):
    async def private(host):
        return ["10.0.0.7"]

    monkeypatch.setattr(rf, "RESOLVER", private)
    with respx.mock(assert_all_called=False) as mock, pytest.raises(rf.HostNotAllowed):
        await make(http, fake_redis, clock, robots=False).get(f"{BASE}/feed")
    assert not mock.calls


@respx.mock
async def test_same_host_redirects_are_followed_up_to_three(http, fake_redis, clock):
    respx.get(f"{BASE}/robots.txt").respond(404)
    respx.get(f"{BASE}/a").respond(301, headers={"Location": "/b"})
    respx.get(f"{BASE}/b").respond(302, headers={"Location": f"{BASE}/c"})
    respx.get(f"{BASE}/c").respond(200, content=b"ok")

    response = await make(http, fake_redis, clock).get(f"{BASE}/a")

    assert response is not None and response.content == b"ok" and response.url == f"{BASE}/c"


@respx.mock
async def test_more_than_three_redirects_are_refused(http, fake_redis, clock):
    respx.get(f"{BASE}/robots.txt").respond(404)
    for i in range(5):
        respx.get(f"{BASE}/r{i}").respond(302, headers={"Location": f"/r{i + 1}"})
    with pytest.raises(rf.RedirectRefused):
        await make(http, fake_redis, clock).get(f"{BASE}/r0")


@respx.mock
async def test_a_redirect_to_another_host_is_refused_and_never_followed(http, fake_redis, clock):
    respx.get(f"{BASE}/robots.txt").respond(404)
    respx.get(f"{BASE}/feed").respond(301, headers={"Location": "https://tracker.example/feed?token=abc"})
    other = respx.get("https://tracker.example/feed").respond(200)

    with pytest.raises(rf.RedirectRefused) as err:
        await make(http, fake_redis, clock, hosts=(HOST, "tracker.example")).get(f"{BASE}/feed")

    assert not other.called
    assert "token" not in str(err.value)


@respx.mock
async def test_robots_disallow_skips_the_url_and_counts_it(http, fake_redis, clock):
    respx.get(f"{BASE}/robots.txt").respond(200, text="User-agent: *\nDisallow: /private/\n")
    page = respx.get(f"{BASE}/private/news").respond(200)
    allowed = respx.get(f"{BASE}/public/news").respond(200, content=b"ok")
    fetcher = make(http, fake_redis, clock)

    assert await fetcher.get(f"{BASE}/private/news") is None
    assert (await fetcher.get(f"{BASE}/public/news")) is not None

    assert not page.called and allowed.called
    assert fetcher.stats["robots_disallowed"] == 1


@respx.mock
async def test_robots_rules_for_our_user_agent_apply(http, fake_redis, clock):
    respx.get(f"{BASE}/robots.txt").respond(
        200, text="User-agent: SentinelCTI-RegionalFeed\nDisallow: /\n\nUser-agent: *\nAllow: /\n"
    )
    assert await make(http, fake_redis, clock).get(f"{BASE}/feed") is None


@respx.mock
async def test_robots_is_cached_for_a_day(http, fake_redis, clock):
    robots = respx.get(f"{BASE}/robots.txt").respond(200, text="User-agent: *\nAllow: /\n")
    respx.get(f"{BASE}/feed").respond(200)
    await make(http, fake_redis, clock).get(f"{BASE}/feed")
    await make(http, fake_redis, clock).get(f"{BASE}/feed")

    assert robots.call_count == 1
    assert 0 < await fake_redis.ttl(f"regional:robots:{HOST}") <= rf.ROBOTS_TTL_SECONDS


@respx.mock
async def test_a_missing_robots_file_allows_everything(http, fake_redis, clock):
    respx.get(f"{BASE}/robots.txt").respond(404)
    respx.get(f"{BASE}/feed").respond(200)
    assert await make(http, fake_redis, clock).get(f"{BASE}/feed") is not None


@pytest.mark.parametrize("failure", ["status", "timeout"])
async def test_robots_5xx_or_timeout_fails_closed(http, fake_redis, clock, failure):
    with respx.mock(assert_all_called=False) as mock:
        robots = mock.get(f"{BASE}/robots.txt")
        if failure == "status":
            robots.respond(503)
        else:
            robots.side_effect = httpx.ConnectTimeout("timed out")
        page = mock.get(f"{BASE}/feed").respond(200)
        with pytest.raises(rf.RobotsUnavailable):
            await make(http, fake_redis, clock).get(f"{BASE}/feed")
        assert not page.called
    assert await fake_redis.get(f"regional:robots:{HOST}") is None  # a failure is never cached


@respx.mock
async def test_requests_to_one_host_are_spaced_by_the_interval(http, fake_redis, clock):
    respx.get(f"{BASE}/robots.txt").respond(404)
    respx.get(f"{BASE}/a").respond(200)
    respx.get(f"{BASE}/b").respond(200)
    respx.get("https://cdn.example/c").respond(200)
    fetcher = make(http, fake_redis, clock, hosts=(HOST, "cdn.example"), robots=False)

    await fetcher.get(f"{BASE}/a")
    await fetcher.get(f"{BASE}/b")
    await fetcher.get("https://cdn.example/c")  # another host: no wait

    assert clock.sleeps == [5.0]


@respx.mock
async def test_spacing_is_shared_between_fetchers_through_redis(http, fake_redis, clock):
    respx.get(f"{BASE}/a").respond(200)
    first = make(http, fake_redis, clock, robots=False, interval=1.0)
    second = make(http, fake_redis, clock, robots=False, interval=1.0)

    await first.get(f"{BASE}/a")
    clock.now += 0.25
    await second.get(f"{BASE}/a")

    assert clock.sleeps == [0.75]


def test_interval_config_is_bounded(settings_env):
    settings_env(regional_min_host_interval_seconds=5)
    assert rf.interval_for({}) == 5.0
    assert rf.interval_for({"min_interval_seconds": 0.1}) == 1.0
    assert rf.interval_for({"min_interval_seconds": 30}) == 30.0
    assert rf.interval_for({"min_interval_seconds": 1}, floor=5.0) == 5.0
    assert rf.max_bytes_for({"max_bytes": 10 * 1024 * 1024}) == 2 * 1024 * 1024
    assert rf.max_bytes_for({"max_bytes": 4096}) == 4096


@respx.mock
async def test_the_response_size_is_capped(http, fake_redis, clock):
    respx.get(f"{BASE}/feed").respond(200, content=b"x" * 5000)
    with pytest.raises(ResponseTooLarge):
        await make(http, fake_redis, clock, robots=False, max_bytes=4096).get(f"{BASE}/feed")


@pytest.mark.parametrize("status", [401, 403, 429])
async def test_auth_walls_and_rate_limits_fail_cleanly(http, fake_redis, clock, status):
    with respx.mock:
        respx.get(f"{BASE}/feed").respond(status, headers={"Retry-After": "1"})
        with pytest.raises(rf.AccessBlocked) as err:
            await make(http, fake_redis, clock, robots=False).get(f"{BASE}/feed?session=secret")
    assert f"HTTP {status}" in str(err.value) and "secret" not in str(err.value)


@pytest.mark.parametrize(
    ("status", "headers", "body"),
    [
        (503, {"cf-mitigated": "challenge"}, b"<html>Just a moment...</html>"),
        (200, {}, b"<html><div class='g-recaptcha' data-sitekey='x'></div></html>"),
        (200, {}, b"<html><script src='/cdn-cgi/challenge-platform/h/b/orchestrate'></script></html>"),
    ],
)
async def test_challenge_pages_are_never_bypassed(http, fake_redis, clock, status, headers, body):
    with respx.mock:
        respx.get(f"{BASE}/feed").respond(status, headers=headers, content=body)
        with pytest.raises(rf.AccessBlocked):
            await make(http, fake_redis, clock, robots=False).get(f"{BASE}/feed")


async def test_other_errors_are_sanitized(http, fake_redis, clock):
    with respx.mock:
        respx.get(f"{BASE}/feed").respond(500)
        with pytest.raises(rf.UpstreamError) as err:
            await make(http, fake_redis, clock, robots=False).get(f"{BASE}/feed", params={"key": "s3cr3t"})
    assert "s3cr3t" not in str(err.value) and "HTTP 500" in str(err.value)


def test_config_hosts_cover_the_url_and_the_allowed_hosts():
    config = {"url": "https://WWW.News.example/rss", "allowed_hosts": ["cdn.news.example"]}
    assert rf.config_hosts(config) == frozenset({"www.news.example", "cdn.news.example"})
