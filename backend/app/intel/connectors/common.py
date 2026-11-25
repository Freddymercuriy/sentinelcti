"""Helpers shared by the IOC feed connectors.

Connectors never touch the database, never log API keys and never put keys or query strings in errors.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Iterator
from typing import Any

from app.core.http import request_with_retries
from app.feeds.base import Batch, FeedContext, IndicatorObservation

MAX_BATCH = 2000
TLP_VALUES = ("clear", "green", "amber", "amber+strict", "red")
_TLP_ALIASES = {"white": "clear", "amber_strict": "amber+strict", "amber-strict": "amber+strict"}


class ConnectorError(Exception):
    """The source answered with an error or unusable data (message is safe to store in feed_runs.error)."""


def require_api_key(ctx: FeedContext, source: str) -> str:
    if not ctx.api_key:
        raise ConnectorError(f"{source}: API key is not configured")
    return ctx.api_key


async def fetch_json(ctx: FeedContext, source: str, method: str, url: str, **kwargs: Any) -> Any:
    result = await request_with_retries(ctx.client, method, url, **kwargs)
    result.raise_for_status()
    try:
        return result.json()
    except ValueError:
        raise ConnectorError(f"{source}: response is not valid JSON") from None


def abusech_has_results(data: Any, source: str) -> bool:
    """abuse.ch APIs answer HTTP 200 with ``query_status``; ``ok`` has data, ``no_result(s)`` is empty."""
    status = data.get("query_status") if isinstance(data, dict) else None
    if status == "ok":
        return True
    if status in ("no_results", "no_result"):
        return False
    raise ConnectorError(f"{source}: query_status={str(status)[:64]}")


def parse_timestamp(value: Any) -> dt.datetime | None:
    """abuse.ch ``YYYY-MM-DD HH:MM:SS[ UTC]``, ISO 8601 (OTX/MISP) or epoch seconds; naive values are UTC."""
    if value is None or value == "":
        return None
    try:
        if isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().isdigit()):
            return dt.datetime.fromtimestamp(int(value), tz=dt.UTC)
        text = str(value).strip().removesuffix(" UTC").replace(" ", "T", 1)
        parsed = dt.datetime.fromisoformat(text)
    except (ValueError, OverflowError, OSError):
        return None
    return parsed.replace(tzinfo=dt.UTC) if parsed.tzinfo is None else parsed.astimezone(dt.UTC)


def as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def as_str_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    items = value.split(",") if isinstance(value, str) else value if isinstance(value, (list, tuple)) else ()
    return tuple(dict.fromkeys(s.strip() for s in items if isinstance(s, str) and s.strip()))


def normalize_tlp(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    v = value.strip().lower().removeprefix("tlp:")
    v = _TLP_ALIASES.get(v, v)
    return v if v in TLP_VALUES else None


def most_restrictive(values: Iterable[str | None]) -> str | None:
    known = [v for v in values if v in TLP_VALUES]
    return max(known, key=TLP_VALUES.index) if known else None


def batches(observations: list[IndicatorObservation], cursor: dict[str, Any] | None) -> Iterator[Batch]:
    """Split into batches of at most ``MAX_BATCH``; only the last carries the new cursor."""
    if not observations:
        yield Batch(cursor=cursor)
        return
    for start in range(0, len(observations), MAX_BATCH):
        chunk = observations[start : start + MAX_BATCH]
        is_last = start + MAX_BATCH >= len(observations)
        yield Batch(indicators=chunk, cursor=cursor if is_last else None)
