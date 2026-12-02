"""Shared helpers of the Module 8 connectors: per-run caps and the fetcher factory (dates: app.regional.dates)."""

from __future__ import annotations

from typing import Any

from app.config import get_settings
from app.feeds.base import FeedContext
from app.regional import fetch as regional_fetch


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
