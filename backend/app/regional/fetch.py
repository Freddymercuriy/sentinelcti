"""Policy-enforcing HTTP fetches for Module 8 connectors: every request a regional connector makes goes through here.

``SourceFetcher.get(url)`` applies, in order:

1. **Host pinning.** https only; the host must be in the source's allowed set: the host of every URL in the source
   ``config`` plus its optional ``allowed_hosts`` (validated on save), or the fixed API host of an API connector.
   No user-info, no other port than 443.
2. **SSRF check** (``app.core.ssrf.validate_url``) right before the request: the host must resolve to public
   addresses only (the egress proxy is the second layer against DNS rebinding).
3. **robots.txt** (web connectors; documented APIs skip it): parsed with ``urllib.robotparser`` and cached in Redis for
   24 h per host. A URL the file disallows for our User-Agent is skipped and counted (``robots_disallowed``). A
   missing file (4xx, RFC 9309 "unavailable") allows everything; a 5xx, a timeout or a transport error on robots.txt
   raises ``RobotsUnavailable``: the run fails closed.
4. **Per-host spacing** in Redis: each request reserves the next slot ``max(now, last slot + interval)`` with an
   optimistic ``WATCH``/``MULTI`` transaction and sleeps until it, so two workers never hit one host closer together
   than the interval (default 5 s, ``SENTINEL_REGIONAL_MIN_HOST_INTERVAL_SECONDS``; a source may set 1-3600 s).
5. **Conditional GET** with the ``ETag``/``Last-Modified`` validators from the cursor; ``304`` is returned as
   ``not_modified``.
6. **Byte cap** per response (``app.core.http.fetch``; default 2 MB, a source config may only lower it).
7. **Redirects** by hand: at most 3, to the same host only (``RedirectRefused`` otherwise), each hop re-checked.
8. **No bypassing.** 401/403/429 and recognizable challenge pages (Cloudflare/DDoS-Guard/CAPTCHA interstitials) raise
   ``AccessBlocked``: the run fails cleanly. Cookies are never kept between requests; nothing logs in.

Errors carry the scheme, host and path only (never a query string, header or key); the runner sanitizes them again.
"""

from __future__ import annotations

import asyncio
import logging
import time
import urllib.robotparser
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from redis.exceptions import WatchError

from app.config import get_settings
from app.core import ssrf
from app.core.http import FetchResult, ResponseTooLarge, fetch, redact_url
from app.core.redis import get_redis

logger = logging.getLogger(__name__)

Resolver = Callable[[str], Awaitable[list[str]]]
Sleep = Callable[[float], Awaitable[None]]
Clock = Callable[[], float]

MAX_REDIRECTS = 3
ROBOTS_TTL_SECONDS = 24 * 3600
ROBOTS_MAX_BYTES = 512 * 1024  # RFC 9309: crawlers must parse at least 500 KiB
ROBOTS_ALLOW_ALL = "\x00allow-all"
MIN_INTERVAL_SECONDS = 1.0
MAX_INTERVAL_SECONDS = 3600.0
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
BLOCKED_STATUSES = frozenset({401, 403, 407, 429, 451})
_CHALLENGE_MARKERS = (
    b"cf-browser-verification",
    b"challenge-platform",
    b"cf_chl_opt",
    b"/cdn-cgi/challenge",
    b"attention required! | cloudflare",
    b"ddos-guard",
    b"g-recaptcha",
    b"h-captcha",
    b"hcaptcha.com",
    b"captcha-delivery",
)

# Tests replace this (``monkeypatch.setattr(fetch, "RESOLVER", ...)``); None = the system resolver.
RESOLVER: Resolver | None = None


class FetchPolicyError(Exception):
    """A request that the collection policy does not allow. The message is safe to store and show."""


class HostNotAllowed(FetchPolicyError):
    pass


class RedirectRefused(FetchPolicyError):
    pass


class AccessBlocked(FetchPolicyError):
    """401/403/429 or a challenge page: never bypassed, the run fails cleanly."""


class RobotsUnavailable(FetchPolicyError):
    """robots.txt answered 5xx or did not answer: fail closed (skip the run)."""


class UpstreamError(FetchPolicyError):
    """Any other non-success status."""


@dataclass(frozen=True)
class Response:
    status_code: int
    headers: httpx.Headers
    content: bytes
    url: str

    @property
    def not_modified(self) -> bool:
        return self.status_code == 304

    @property
    def etag(self) -> str | None:
        return self.headers.get("etag")

    @property
    def last_modified(self) -> str | None:
        return self.headers.get("last-modified")

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def config_hosts(config: dict[str, Any], url_keys: Iterable[str] = ("url",)) -> frozenset[str]:
    """The source's allowed host set: hosts of the config URLs plus ``allowed_hosts``."""
    hosts = {host_of(str(config[k])) for k in url_keys if config.get(k)}
    hosts.update(str(h).lower().rstrip(".") for h in config.get("allowed_hosts") or ())
    return frozenset(h for h in hosts if h)


def interval_for(config: dict[str, Any], floor: float | None = None) -> float:
    """Seconds between two requests to one host: the source's ``min_interval_seconds`` or the deployment default."""
    configured = config.get("min_interval_seconds")
    base = float(configured) if configured is not None else get_settings().regional_min_host_interval_seconds
    value = max(MIN_INTERVAL_SECONDS, min(MAX_INTERVAL_SECONDS, base))
    return max(value, floor) if floor is not None else value


def max_bytes_for(config: dict[str, Any]) -> int:
    default = get_settings().regional_fetch_max_bytes
    configured = config.get("max_bytes")
    return min(default, int(configured)) if configured else default


def _safe(url: str) -> str:
    return redact_url(url)


def has_challenge_marker(content: bytes) -> bool:
    """A recognizable challenge/CAPTCHA interstitial in the first 16 KiB of a body."""
    head = content[:16384].lower()
    return any(marker in head for marker in _CHALLENGE_MARKERS)


def looks_like_challenge(response: FetchResult | Response) -> bool:
    if response.headers.get("cf-mitigated", "").lower() == "challenge":
        return True
    return has_challenge_marker(response.content)


async def wait_for_slot(redis: Any, key: str, interval: float, *, clock: Clock, sleep: Sleep) -> None:
    """Reserve the next request slot under ``key`` (``max(now, last slot + interval)``) and sleep until it.

    An optimistic ``WATCH``/``MULTI`` transaction, so two workers never use one host closer together than
    ``interval`` seconds. Shared by ``SourceFetcher`` and the onion client (``app.regional.darkweb.client``).
    """
    slot = 0.0
    while True:
        async with redis.pipeline(transaction=True) as pipe:
            try:
                await pipe.watch(key)
                raw = await pipe.get(key)
                last = float(raw) if raw is not None else 0.0
                now = clock()
                slot = max(now, last + interval)
                pipe.multi()
                pipe.set(key, repr(slot), ex=int(interval + max(0.0, slot - now)) + 60)
                await pipe.execute()
                break
            except WatchError:
                continue
    wait = slot - clock()
    if wait > 0:
        await sleep(wait)


@dataclass
class SourceFetcher:
    client: httpx.AsyncClient
    source_key: str
    allowed_hosts: frozenset[str]
    interval: float
    max_bytes: int
    check_robots: bool = True
    user_agent: str = field(default_factory=lambda: get_settings().regional_user_agent)
    clock: Clock = time.time
    sleep: Sleep = asyncio.sleep
    resolve: Resolver | None = None
    redis: Any = None
    stats: Counter[str] = field(default_factory=Counter)

    def __post_init__(self) -> None:
        if self.redis is None:
            self.redis = get_redis()
        if self.resolve is None:
            self.resolve = RESOLVER

    # ------------------------------------------------------------------ public

    async def get(
        self,
        url: str,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        accept: str | None = None,
    ) -> Response | None:
        """The response (2xx or 304), or ``None`` when robots.txt disallows the URL (counted in ``stats``)."""
        current = url
        extra = dict(headers or {})
        if etag:
            extra["If-None-Match"] = etag
        if last_modified:
            extra["If-Modified-Since"] = last_modified
        if accept:
            extra["Accept"] = accept
        for hop in range(MAX_REDIRECTS + 1):
            self._check_url(current)
            if self.check_robots and not await self._robots_allow(current):
                self.stats["robots_disallowed"] += 1
                logger.info(
                    "regional fetch skipped by robots.txt", extra={"source_key": self.source_key, "url": _safe(current)}
                )
                return None
            result = await self._request(current, params=params if hop == 0 else None, headers=extra)
            self.stats["requests"] += 1
            if result.status_code in REDIRECT_STATUSES:
                current = self._redirect_target(current, result)
                continue
            if result.status_code in BLOCKED_STATUSES or looks_like_challenge(result):
                raise AccessBlocked(
                    f"access to {_safe(result.url)} is restricted (HTTP {result.status_code}); "
                    "no login, CAPTCHA or wall is ever bypassed"
                )
            if result.status_code == 304:
                self.stats["not_modified"] += 1
            elif not 200 <= result.status_code < 300:
                raise UpstreamError(f"HTTP {result.status_code} from {_safe(result.url)}")
            return Response(result.status_code, result.headers, result.content, result.url)
        raise RedirectRefused(f"more than {MAX_REDIRECTS} redirects from {_safe(url)}")

    # ------------------------------------------------------------------ checks

    def _check_url(self, url: str) -> None:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            raise HostNotAllowed("malformed url") from None
        if parts.scheme != "https":
            raise HostNotAllowed(f"only https is allowed ({_safe(url)})")
        if parts.username is not None or parts.password is not None:
            raise HostNotAllowed("credentials in urls are not allowed")
        if port not in (None, 443):
            raise HostNotAllowed(f"only the default https port is allowed ({_safe(url)})")
        host = host_of(url)
        if host not in self.allowed_hosts:
            raise HostNotAllowed(f"host {host or '(none)'} is not registered for source {self.source_key}")

    def _redirect_target(self, current: str, result: FetchResult) -> str:
        location = result.headers.get("location")
        if not location:
            raise RedirectRefused(f"redirect without a location from {_safe(current)}")
        target = urljoin(current, location.strip())
        if host_of(target) != host_of(current) or urlsplit(target).scheme != "https":
            raise RedirectRefused(f"redirect from {_safe(current)} to another host or scheme was refused")
        return target

    async def _request(self, url: str, *, params: dict[str, str] | None, headers: dict[str, str]) -> FetchResult:
        try:
            await ssrf.validate_url(url, resolve=self.resolve)
        except ssrf.UnsafeDestination as exc:
            raise HostNotAllowed(f"{_safe(url)}: {exc}") from None
        await self._wait_for_slot(host_of(url))
        merged = {"User-Agent": self.user_agent, **headers}
        try:
            return await fetch(
                self.client, "GET", url, max_bytes=self.max_bytes, params=params, headers=merged, follow_redirects=False
            )
        except ResponseTooLarge:
            raise ResponseTooLarge(f"response from {_safe(url)} exceeds {self.max_bytes} bytes") from None
        except httpx.TimeoutException:
            raise UpstreamError(f"timeout fetching {_safe(url)}") from None
        except httpx.TransportError as exc:
            raise UpstreamError(f"{type(exc).__name__} fetching {_safe(url)}") from None

    # ------------------------------------------------------------------ host spacing

    async def _wait_for_slot(self, host: str) -> None:
        await wait_for_slot(
            self.redis, f"regional:fetch:host:{host}", self.interval, clock=self.clock, sleep=self.sleep
        )

    # ------------------------------------------------------------------ robots.txt

    async def _robots_allow(self, url: str) -> bool:
        parts = urlsplit(url)
        host = host_of(url)
        cache_key = f"regional:robots:{host}"
        cached = await self.redis.get(cache_key)
        if cached is None:
            body = await self._load_robots(f"https://{parts.netloc}/robots.txt")
            await self.redis.set(cache_key, body.encode("utf-8"), ex=ROBOTS_TTL_SECONDS)
        else:
            body = cached.decode("utf-8", errors="replace") if isinstance(cached, bytes) else str(cached)
        if body == ROBOTS_ALLOW_ALL:
            return True
        parser = urllib.robotparser.RobotFileParser()
        parser.parse(body.splitlines())
        return parser.can_fetch(self.user_agent, url)

    async def _load_robots(self, robots_url: str) -> str:
        current = robots_url
        for _ in range(MAX_REDIRECTS + 1):
            try:
                await ssrf.validate_url(current, resolve=self.resolve)
                await self._wait_for_slot(host_of(current))
                result = await fetch(
                    self.client,
                    "GET",
                    current,
                    max_bytes=ROBOTS_MAX_BYTES,
                    headers={"User-Agent": self.user_agent},
                    follow_redirects=False,
                )
            except ssrf.UnsafeDestination as exc:
                raise HostNotAllowed(f"{_safe(current)}: {exc}") from None
            except (httpx.TransportError, ResponseTooLarge) as exc:
                raise RobotsUnavailable(
                    f"robots.txt of {host_of(current)} could not be read ({type(exc).__name__}); skipping the run"
                ) from None
            self.stats["requests"] += 1
            if result.status_code in REDIRECT_STATUSES:
                location = result.headers.get("location") or ""
                target = urljoin(current, location.strip())
                if not location or host_of(target) != host_of(current) or urlsplit(target).scheme != "https":
                    return ROBOTS_ALLOW_ALL  # RFC 9309: an unfollowable redirect counts as "unavailable"
                current = target
                continue
            if 200 <= result.status_code < 300:
                return result.text
            if 400 <= result.status_code < 500:
                return ROBOTS_ALLOW_ALL  # "unavailable": no restrictions (RFC 9309 2.3.1.3)
            raise RobotsUnavailable(
                f"robots.txt of {host_of(current)} answered HTTP {result.status_code}; skipping the run"
            )
        return ROBOTS_ALLOW_ALL


def fetcher_for(
    ctx_client: httpx.AsyncClient,
    source_key: str,
    *,
    allowed_hosts: frozenset[str],
    config: dict[str, Any],
    check_robots: bool,
    interval_floor: float | None = None,
    sleep: Sleep | None = None,
    clock: Clock | None = None,
) -> SourceFetcher:
    kwargs: dict[str, Any] = {}
    if sleep is not None:
        kwargs["sleep"] = sleep
    if clock is not None:
        kwargs["clock"] = clock
    return SourceFetcher(
        client=ctx_client,
        source_key=source_key,
        allowed_hosts=allowed_hosts,
        interval=interval_for(config, interval_floor),
        max_bytes=max_bytes_for(config),
        check_robots=check_robots,
        **kwargs,
    )
