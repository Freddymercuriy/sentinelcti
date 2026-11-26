"""Helpers shared by the vulnerability connectors (HTTP JSON fetch, field cleaning)."""

from __future__ import annotations

import asyncio
import datetime as dt
import re
from collections.abc import Awaitable, Callable, Iterable
from typing import Any

import httpx

from app.core.http import redact_url, request_with_retries

Sleep = Callable[[float], Awaitable[None]]
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
CWE_ID = re.compile(r"^CWE-\d+$")


class FeedFormatError(ValueError):
    """The source answered with something other than its documented format."""


async def get_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    sleep: Sleep = asyncio.sleep,
    max_bytes: int | None = None,
) -> Any:
    """GET with retries, size cap and status check; returns the decoded JSON document."""
    result = await request_with_retries(
        client, "GET", url, params=params, headers=headers, sleep=sleep, max_bytes=max_bytes
    )
    result.raise_for_status()
    try:
        return result.json()
    except ValueError:
        raise FeedFormatError(f"response from {redact_url(result.url)} is not valid JSON") from None


def clean_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def normalize_cve_id(value: Any) -> str | None:
    """Upper-cased, trimmed id; format validation happens in the sink (invalid ids count as rejected)."""
    text = clean_text(value)
    return text.upper() if text else None


def parse_date(value: Any) -> dt.date | None:
    text = clean_text(value)
    if not text:
        return None
    try:
        return dt.date.fromisoformat(text[:10])
    except ValueError:
        return None


def cwe_ids(values: Iterable[Any]) -> tuple[str, ...]:
    """Valid ``CWE-<n>`` ids in order, without duplicates (drops NVD-CWE-noinfo/NVD-CWE-Other)."""
    seen: dict[str, None] = {}
    for value in values:
        text = clean_text(value)
        if text and CWE_ID.match(text.upper()):
            seen.setdefault(text.upper(), None)
    return tuple(seen)
