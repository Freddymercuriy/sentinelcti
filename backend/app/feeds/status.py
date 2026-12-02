"""Feed health and scheduling helpers shared by the scheduler task and the ``/feeds`` API."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from typing import Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import FeedSource, Integration

FeedStatus = Literal["ok", "failing", "disabled", "missing_key", "never_run"]


async def configured_integrations(session: AsyncSession, names: Iterable[str | None]) -> set[str]:
    """Names of enabled integrations that hold a secret (checked without decrypting anything)."""
    wanted = {name for name in names if name}
    if not wanted:
        return set()
    rows = await session.execute(
        select(Integration.name).where(
            Integration.name.in_(wanted),
            Integration.enabled.is_(True),
            Integration.secret_ciphertext.is_not(None),
        )
    )
    return set(rows.scalars())


def has_key(source: FeedSource, configured: set[str]) -> bool:
    return bool(source.integration_name) and source.integration_name in configured


def feed_status(source: FeedSource, *, has_key: bool) -> FeedStatus:
    if not source.enabled:
        return "disabled"
    if source.requires_key and not has_key:
        return "missing_key"
    if source.last_run_at is None:
        return "never_run"
    if source.consecutive_failures > 0:
        return "failing"
    return "ok"


def is_due(source: FeedSource, now: dt.datetime) -> bool:
    if source.next_run_at is not None and source.next_run_at > now:
        return False  # the source asked us to back off (e.g. a Telegram FLOOD_WAIT)
    return source.last_run_at is None or source.last_run_at + dt.timedelta(seconds=source.interval_seconds) <= now
