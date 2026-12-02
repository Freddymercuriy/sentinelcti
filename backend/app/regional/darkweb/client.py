"""Tor-only HTTP client for onion listing pages (Module 8 stage 6; it runs on the darkweb worker only).

Before any socket is opened, ``OnionClient`` checks:

1. **the host**: the source's ``base_url`` must be ``http://<56 base32 characters>.onion`` (v3). v2 addresses
   (16 characters), other names, IP literals, user-info, ports, paths and other schemes are refused
   (``OnionPolicyError``). This check runs first, before the proxy is even looked at;
2. **the proxy**: ``SENTINEL_DARKWEB_PROXY_URL`` must be ``socks5h://host:port`` without credentials. Only the darkweb
   worker sets it; anywhere else an onion run fails (``TorUnavailable``). The HTTP client is built with this one
   SOCKS transport and ``trust_env=False`` (``HTTP(S)_PROXY``, ``ALL_PROXY`` and ``NO_PROXY`` are ignored), so there
   is no other route and no clearnet fallback;
3. **the path**: only the source's ``list_paths`` are ever requested (links on a page are never followed);
4. **spacing**: one request per onion host per interval (Redis, ``app.regional.fetch.wait_for_slot``).

Name resolution: httpx hands ``socks5``/``socks5h`` proxies to ``httpcore.AsyncSOCKSProxy``, which opens TCP to the
proxy only and puts the target host into the SOCKS5 CONNECT request; socksio encodes every host that is not an IP
literal as a domain name (address type 3). Tor resolves the onion name itself, so this process never calls
``getaddrinfo`` for it (read in the source of httpx 0.28.1, httpcore 1.0.9 and socksio 1.0.0; the tests run the
real stack against a local fake SOCKS server with the resolver patched).

Responses: 200 only (3xx is refused and never followed: list the target path instead); ``text/html`` only, checked
from the headers before the body is read (anything else is never downloaded); at most 2 MB, also counted after
decompression (a source may lower it); cookies are never stored, so none is ever sent. 401/403/407/429/451 fail the
run (``AccessBlocked``); login and CAPTCHA pages are recognized by the parser. Nothing is ever bypassed.

Errors never name the onion host or the path: they end up in ``feed_runs.error`` and in the ``feed.failed`` event,
which alert channels may carry off the platform. They name the listed path by its position instead.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.cookiejar
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config import get_settings
from app.core.http import ResponseTooLarge
from app.core.redis import get_redis
from app.regional import fetch as regional_fetch

ONION_V3_HOST = re.compile(r"^[a-z2-7]{56}\.onion$")
# One leading slash (``//`` would be a network-path reference), then RFC 3986 path and query characters only:
# no whitespace, backslash or fragment.
LIST_PATH = re.compile(r"^/(?:[A-Za-z0-9._~!$&'()*+,;=:@%?-][A-Za-z0-9._~!$&'()*+,;=:@%/?-]*)?$")
MAX_LIST_PATH = 200
MAX_LISTING_BYTES = 2 * 1024 * 1024
HTML_TYPES = frozenset({"text/html"})
# A media type quoted in an error only when it looks like one (the header is the site's text, not ours)
MEDIA_TYPE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,40}/[a-z0-9][a-z0-9.+-]{0,60}$")
PROXY_SCHEME = "socks5h"
SLOT_PREFIX = "darkweb:fetch:host:"


class OnionPolicyError(regional_fetch.HostNotAllowed):
    """A request the onion policy refuses; nothing was contacted."""


class TorUnavailable(regional_fetch.FetchPolicyError):
    """No usable Tor proxy (not configured, or not reachable): the run fails. There is no fallback."""


class OnionUnreachable(regional_fetch.UpstreamError):
    """Tor could not reach the onion service (a SOCKS error or a timeout)."""


class ContentRefused(regional_fetch.FetchPolicyError):
    """The page is not text/html: it is not downloaded."""


def onion_host(base_url: str) -> str:
    """The v3 onion host of ``base_url`` (``http://<56 base32>.onion``, optional ``/``); else ``OnionPolicyError``."""
    try:
        parts = urlsplit(base_url)
    except (TypeError, ValueError, AttributeError):
        raise OnionPolicyError("the onion address is malformed") from None
    if parts.scheme != "http":
        raise OnionPolicyError("an onion address uses http:// (Tor encrypts the connection end to end)")
    if not ONION_V3_HOST.match(parts.netloc):
        raise OnionPolicyError(
            "only v3 onion addresses are allowed: 56 base32 characters and .onion, without port or credentials"
        )
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise OnionPolicyError("the onion address carries no path; listing pages go in list_paths")
    return parts.netloc


def check_list_path(path: Any) -> str:
    if not isinstance(path, str) or len(path) > MAX_LIST_PATH or not LIST_PATH.match(path):
        raise OnionPolicyError("a list path starts with one / and holds no whitespace, backslash or fragment")
    return path


def listing_url(host: str, path: str) -> str:
    """``http://<host><path>``; refused unless it parses back to exactly that onion host."""
    url = f"http://{host}{check_list_path(path)}"
    parts = urlsplit(url)
    if parts.netloc != host or parts.fragment:
        raise OnionPolicyError("a list path must stay on the source's onion host")
    return url


def proxy_url(value: str | None) -> str:
    """The Tor proxy as ``socks5h://host:port``; ``TorUnavailable`` when unset or not a plain socks5h URL."""
    if not value:
        raise TorUnavailable(
            "no Tor proxy is configured (SENTINEL_DARKWEB_PROXY_URL): onion sources run on the darkweb worker only"
        )
    try:
        parts = urlsplit(value.strip())
        port = parts.port
    except ValueError:
        raise TorUnavailable("SENTINEL_DARKWEB_PROXY_URL is malformed") from None
    if parts.scheme != PROXY_SCHEME:
        raise TorUnavailable("SENTINEL_DARKWEB_PROXY_URL must be a socks5h:// URL (Tor resolves the names)")
    if (
        parts.username is not None
        or parts.password is not None
        or not parts.hostname
        or port is None
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        raise TorUnavailable("SENTINEL_DARKWEB_PROXY_URL must be socks5h://host:port, without credentials or a path")
    return f"{PROXY_SCHEME}://{parts.netloc}"


def _no_cookies() -> http.cookiejar.CookieJar:
    """A jar whose policy accepts no domain: a Set-Cookie is never stored, so no cookie is ever sent back.

    Passed to httpx as the raw ``CookieJar``: httpx keeps that object, whereas an ``httpx.Cookies`` argument would be
    copied into a new jar with the default (accept-all) policy.
    """
    return http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))


@dataclass
class OnionClient:
    """One source's onion host and listed paths over Tor. Use as ``async with OnionClient(...) as client``."""

    base_url: str
    list_paths: tuple[str, ...]
    interval: float
    max_bytes: int = MAX_LISTING_BYTES
    proxy: str | None = None  # default: SENTINEL_DARKWEB_PROXY_URL
    user_agent: str | None = None
    timeout: float | None = None
    clock: regional_fetch.Clock = time.time
    sleep: regional_fetch.Sleep = asyncio.sleep
    redis: Any = None
    stats: Counter[str] = field(default_factory=Counter)

    def __post_init__(self) -> None:
        self.host = onion_host(self.base_url)  # first: a refused host never gets as far as the proxy
        self.list_paths = tuple(check_list_path(p) for p in self.list_paths)
        if not self.list_paths:
            raise OnionPolicyError("an onion source needs at least one list path")
        settings = get_settings()
        tor = proxy_url(self.proxy if self.proxy is not None else settings.darkweb_proxy_url)
        self.max_bytes = max(1, min(int(self.max_bytes), MAX_LISTING_BYTES))
        self.timeout = float(self.timeout or settings.darkweb_timeout_seconds)
        self._deadline = 2 * self.timeout  # httpcore reads the SOCKS replies without a timeout of its own
        if self.redis is None:
            self.redis = get_redis()
        self._slot_key = SLOT_PREFIX + hashlib.sha256(self.host.encode()).hexdigest()[:16]
        self._http = httpx.AsyncClient(
            # The only transport: SOCKS5 to Tor. trust_env=False: no proxy or certificate settings from the
            # environment (the prod config map sets HTTPS_PROXY for other clients).
            transport=httpx.AsyncHTTPTransport(
                proxy=httpx.Proxy(tor), retries=0, limits=httpx.Limits(max_connections=1, max_keepalive_connections=1)
            ),
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(self.timeout),
            cookies=_no_cookies(),
            headers={
                "User-Agent": self.user_agent or settings.darkweb_user_agent,
                "Accept": "text/html",
                "Accept-Language": "en-US,en;q=0.5",
            },
        )

    async def __aenter__(self) -> OnionClient:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    async def get(self, path: str) -> bytes:
        """The body of one listed page; a ``FetchPolicyError`` subclass or ``ResponseTooLarge`` otherwise."""
        if path not in self.list_paths:
            raise OnionPolicyError("only the source's list paths are fetched")
        position = self.list_paths.index(path) + 1
        url = listing_url(self.host, path)
        await regional_fetch.wait_for_slot(
            self.redis, self._slot_key, self.interval, clock=self.clock, sleep=self.sleep
        )
        self.stats["requests"] += 1
        try:
            async with asyncio.timeout(self._deadline):
                return await self._read(url, position)
        except (regional_fetch.FetchPolicyError, ResponseTooLarge):
            raise
        except TimeoutError:
            raise OnionUnreachable(f"list path #{position}: no answer through Tor in time") from None
        except (httpx.ConnectError, httpx.ConnectTimeout):
            raise TorUnavailable(
                f"the Tor SOCKS proxy is not reachable (list path #{position}); onion runs never fall back to a "
                "direct connection"
            ) from None
        except httpx.ProxyError:
            raise OnionUnreachable(f"list path #{position}: Tor could not reach the onion service") from None
        except httpx.TimeoutException:
            raise OnionUnreachable(f"list path #{position}: timeout through Tor") from None
        except httpx.HTTPError as exc:
            raise regional_fetch.UpstreamError(f"list path #{position}: {type(exc).__name__}") from None

    async def _read(self, url: str, position: int) -> bytes:
        async with self._http.stream("GET", url) as resp:
            status = resp.status_code
            if status in regional_fetch.REDIRECT_STATUSES:
                self.stats["redirects_refused"] += 1
                raise regional_fetch.RedirectRefused(
                    f"list path #{position} redirects (HTTP {status}); redirects are never followed, list the target "
                    "path instead"
                )
            if status in regional_fetch.BLOCKED_STATUSES:
                raise regional_fetch.AccessBlocked(
                    f"list path #{position}: access is restricted (HTTP {status}); no login, CAPTCHA or wall is ever "
                    "bypassed"
                )
            if status != 200:
                raise regional_fetch.UpstreamError(f"list path #{position}: HTTP {status}")
            media_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if media_type not in HTML_TYPES:
                self.stats["content_refused"] += 1
                shown = media_type if MEDIA_TYPE.match(media_type) else "an unknown content type"
                raise ContentRefused(f"list path #{position}: {shown} is not text/html; nothing else is downloaded")
            declared = resp.headers.get("content-length", "").strip()
            if declared.isdigit() and int(declared) > self.max_bytes:
                raise ResponseTooLarge(f"list path #{position}: the page exceeds {self.max_bytes} bytes")
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body.extend(chunk)
                if len(body) > self.max_bytes:
                    raise ResponseTooLarge(f"list path #{position}: the page exceeds {self.max_bytes} bytes")
        self.stats["pages"] += 1
        return bytes(body)
