"""Shared helpers of the Module 8 connectors: date parsing, per-run caps and the fetcher factory."""

from __future__ import annotations

import datetime as dt
import email.utils
import re
from collections.abc import Iterable
from typing import Any

from app.config import get_settings
from app.feeds.base import FeedContext
from app.regional import fetch as regional_fetch

_COMPACT = re.compile(r"^(\d{4})(\d{2})(\d{2})T?(\d{2})(\d{2})(\d{2})Z?$")


def to_utc(value: dt.datetime) -> dt.datetime:
    return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value.astimezone(dt.UTC)


def parse_datetime(value: Any, formats: Iterable[str] = ()) -> dt.datetime | None:
    """RFC 822 (RSS), ISO 8601 (Atom, APIs), GDELT's ``YYYYMMDDTHHMMSSZ`` or one of ``formats``; naive -> UTC."""
    if value is None:
        return None
    text = " ".join(str(value).split())
    if not text:
        return None
    for fmt in formats:
        try:
            return to_utc(dt.datetime.strptime(text, fmt))
        except ValueError:
            continue
    if m := _COMPACT.match(text):
        year, month, day, hour, minute, second = (int(g) for g in m.groups())
        try:
            return dt.datetime(year, month, day, hour, minute, second, tzinfo=dt.UTC)
        except ValueError:
            return None
    try:
        return to_utc(dt.datetime.fromisoformat(text.replace(" ", "T", 1) if "T" not in text else text))
    except ValueError:
        pass
    try:
        return to_utc(email.utils.parsedate_to_datetime(text))
    except (TypeError, ValueError, IndexError):
        return None


def max_items(config: dict[str, Any]) -> int:
    default = get_settings().regional_max_items_per_run
    configured = config.get("max_items")
    return min(default, int(configured)) if configured else default


def make_fetcher(
    ctx: FeedContext,
    allowed_hosts: frozenset[str],
    *,
    check_robots: bool,
    interval_floor: float | None = None,
    sleep: regional_fetch.Sleep | None = None,
    clock: regional_fetch.Clock | None = None,
) -> regional_fetch.SourceFetcher:
    return regional_fetch.fetcher_for(
        ctx.client,
        ctx.source_key,
        allowed_hosts=allowed_hosts,
        config=ctx.source_config,
        check_robots=check_robots,
        interval_floor=interval_floor,
        sleep=sleep,
        clock=clock,
    )


def stats_of(fetcher: regional_fetch.SourceFetcher, **extra: int) -> dict[str, int]:
    stats = {k: int(v) for k, v in fetcher.stats.items() if v}
    stats.update({k: v for k, v in extra.items() if v})
    return stats
