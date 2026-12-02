"""Outbound HTTP for connectors and channels.

* ``outbound_client()``: shared defaults (User-Agent, timeout, egress proxy, no redirects).
* ``fetch()``: streams the body and enforces a byte cap (also on decompressed data) -> ``FetchResult``.
* ``request_with_retries()``: retries transport errors and 429/502/503/504 with jittered exponential
  backoff, honouring ``Retry-After``.
Error messages never include query strings (API keys sometimes travel there).
"""

from __future__ import annotations

import asyncio
import email.utils
import json
import random
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config import get_settings

RETRYABLE_STATUS = frozenset({429, 502, 503, 504})


class ResponseTooLarge(Exception):
    """Response body exceeded the configured cap."""


class OutboundHTTPError(Exception):
    def __init__(self, status_code: int, url: str) -> None:
        self.status_code = status_code
        self.url = redact_url(url)
        super().__init__(f"HTTP {status_code} from {self.url}")


# Telegram Bot API URLs carry the bot token in the path (``/bot<token>/<method>``); never let it through.
_BOT_TOKEN_PATH = re.compile(r"/bot\d+:[^/?#\s]*")


def redact_url(url: str) -> str:
    """Scheme, host and path only (no userinfo, query or fragment); ``/bot<token>`` path segments are masked."""
    parts = urlsplit(url)
    host = parts.netloc.rpartition("@")[2]
    return f"{parts.scheme}://{host}{_BOT_TOKEN_PATH.sub('/bot***', parts.path)}"


@dataclass(frozen=True)
class FetchResult:
    status_code: int
    headers: httpx.Headers
    content: bytes
    url: str

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.content)

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300

    def raise_for_status(self) -> None:
        if not self.ok:
            raise OutboundHTTPError(self.status_code, self.url)


def outbound_client(
    *,
    timeout: float | None = None,
    headers: dict[str, str] | None = None,
    base_url: str = "",
    follow_redirects: bool = False,
    verify: bool | str = True,
) -> httpx.AsyncClient:
    s = get_settings()
    merged = {"User-Agent": s.user_agent}
    merged.update(headers or {})
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout or s.http_timeout_seconds),
        headers=merged,
        base_url=base_url,
        follow_redirects=follow_redirects,
        proxy=s.outbound_proxy_url,
        verify=verify,
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
    )


async def fetch(
    client: httpx.AsyncClient, method: str, url: str, *, max_bytes: int | None = None, **kwargs: Any
) -> FetchResult:
    limit = max_bytes or get_settings().http_max_response_bytes
    async with client.stream(method, url, **kwargs) as resp:
        declared = resp.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > limit:
            raise ResponseTooLarge(f"response from {redact_url(str(resp.url))} exceeds {limit} bytes")
        buf = bytearray()
        async for chunk in resp.aiter_bytes():
            buf.extend(chunk)
            if len(buf) > limit:
                raise ResponseTooLarge(f"response from {redact_url(str(resp.url))} exceeds {limit} bytes")
        return FetchResult(resp.status_code, resp.headers, bytes(buf), str(resp.url))


def _retry_after(headers: httpx.Headers) -> float | None:
    value = headers.get("retry-after")
    if not value:
        return None
    if value.strip().isdigit():
        return float(value.strip())
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, when.timestamp() - time.time())


async def request_with_retries(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    attempts: int = 4,
    base_delay: float = 1.0,
    max_delay: float = 120.0,
    max_bytes: int | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    **kwargs: Any,
) -> FetchResult:
    """Returns the final response (possibly non-2xx); raises only on exhausted transport errors."""
    for attempt in range(1, attempts + 1):
        backoff = min(max_delay, base_delay * 2 ** (attempt - 1) * (0.5 + random.random()))  # noqa: S311
        try:
            result = await fetch(client, method, url, max_bytes=max_bytes, **kwargs)
        except httpx.TransportError:
            if attempt == attempts:
                raise
            await sleep(backoff)
            continue
        if result.status_code in RETRYABLE_STATUS and attempt < attempts:
            hinted = _retry_after(result.headers)
            await sleep(min(max_delay, hinted) if hinted is not None else backoff)
            continue
        return result
    raise AssertionError("unreachable")  # pragma: no cover
