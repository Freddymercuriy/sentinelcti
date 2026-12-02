"""Feed sources: health, configuration, manual runs and run history (docs/API.md, "Feeds")."""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Path
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.api.pagination import Limit
from app.core import audit
from app.db import get_session
from app.feeds import tasks as feed_tasks
from app.feeds.base import connector_available
from app.feeds.schemas import FeedOut, FeedRunOut, FeedUpdate, QueuedOut
from app.feeds.status import configured_integrations, feed_status, has_key
from app.models import FeedRun, FeedSource
from app.models.intel import FEED_KEYS, SOURCE_KEY_PATTERN
from app.regional.registry import ensure_logged_in, ensure_runnable
from app.security.deps import require
from app.security.rbac import Principal

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/feeds", tags=["feeds"])

FeedKey = Annotated[str, Path(min_length=1, max_length=48, pattern=SOURCE_KEY_PATTERN)]
FeedModule = Literal["intel", "regional"]


async def _get_source(session: AsyncSession, key: str) -> FeedSource:
    source = await session.scalar(select(FeedSource).where(FeedSource.key == key))
    if source is None:
        raise ApiError(404, "not_found", "Feed not found")
    return source


async def _latest_runs(session: AsyncSession, source_ids: list[uuid.UUID]) -> dict[uuid.UUID, FeedRun]:
    if not source_ids:
        return {}
    rows = await session.execute(
        select(FeedRun)
        .where(FeedRun.source_id.in_(source_ids))
        .ext(distinct_on(FeedRun.source_id))
        .order_by(FeedRun.source_id, FeedRun.started_at.desc(), FeedRun.id.desc())
    )
    return {run.source_id: run for run in rows.scalars()}


def _feed_out(source: FeedSource, configured: set[str], last_run: FeedRun | None) -> FeedOut:
    key_present = has_key(source, configured)
    return FeedOut(
        key=source.key,
        name=source.name,
        enabled=source.enabled,
        reliability=source.reliability,
        default_confidence=source.default_confidence,
        interval_seconds=source.interval_seconds,
        requires_key=source.requires_key,
        has_key=key_present,
        default_tlp=source.default_tlp,
        last_run_at=source.last_run_at,
        last_success_at=source.last_success_at,
        consecutive_failures=source.consecutive_failures,
        status=feed_status(source, has_key=key_present),
        last_run=FeedRunOut.model_validate(last_run) if last_run is not None else None,
    )


async def _describe(session: AsyncSession, sources: list[FeedSource]) -> list[FeedOut]:
    configured = await configured_integrations(session, (s.integration_name for s in sources))
    latest = await _latest_runs(session, [s.id for s in sources])
    return [_feed_out(s, configured, latest.get(s.id)) for s in sources]


def _order(source: FeedSource) -> tuple[int, str, str]:
    """Built-in feeds first in ``FEED_KEYS`` order, then every other source by name (key breaks ties)."""
    if source.key in FEED_KEYS:
        return (FEED_KEYS.index(source.key), "", source.key)
    return (len(FEED_KEYS), source.name.casefold(), source.key)


@router.get("", response_model=list[FeedOut])
async def list_feeds(
    module: FeedModule | None = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("feeds:read")),
) -> list[FeedOut]:
    stmt = select(FeedSource)
    if module is not None:
        stmt = stmt.where(FeedSource.module == module)
    sources = sorted((await session.execute(stmt)).scalars(), key=_order)
    return await _describe(session, sources)


@router.patch("/{key}", response_model=FeedOut)
async def configure_feed(
    key: FeedKey,
    body: FeedUpdate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("feeds:configure")),
) -> FeedOut:
    source = await _get_source(session, key)
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    if changes.get("enabled") and source.module != "intel" and not connector_available(source.connector):
        raise ApiError(409, "connector_unavailable", "This source's connector is not available in this release")
    if changes.get("enabled") and source.connector in feed_tasks.DARKWEB_CONNECTORS:
        # onion sources are enabled only through POST /regional/sources/{key}/enable (regional:configure), which also
        # runs the ransomware.live overlap check
        raise ApiError(
            409,
            "regional_configure_required",
            "Onion sources are enabled on the Regional sources page (regional:configure), not here",
        )
    if changes.get("enabled") and source.module == "regional":
        ensure_runnable(source.connector, dict(source.config or {}))
        await ensure_logged_in(session, source.connector)
    before = {field: getattr(source, field) for field in changes}
    for field, value in changes.items():
        setattr(source, field, value)
    if changes:
        await audit.record(
            session,
            action="feed.configure",
            actor=principal,
            target_type="feed_source",
            target_id=key,
            details={"changes": {k: {"from": before[k], "to": v} for k, v in changes.items()}},
        )
    await session.commit()
    [out] = await _describe(session, [source])
    return out


@router.post("/{key}/run", status_code=202, response_model=QueuedOut)
async def run_feed_now(
    key: FeedKey,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("feeds:run")),
) -> QueuedOut:
    source = await _get_source(session, key)
    if not source.enabled:
        raise ApiError(409, "conflict", "This feed is disabled; enable it before running it")
    if source.requires_key and not has_key(source, await configured_integrations(session, [source.integration_name])):
        raise ApiError(409, "conflict", "This feed needs an API key; configure its integration first")
    await audit.record(
        session,
        action="feed.run",
        actor=principal,
        target_type="feed_source",
        target_id=key,
        details={"trigger": "manual"},
    )
    try:
        if source.connector in feed_tasks.DARKWEB_CONNECTORS:  # the darkweb worker only (Tor), never another queue
            await feed_tasks.enqueue_darkweb_pull(
                key, "manual", principal.user_id, hold_seconds=source.interval_seconds
            )
        else:
            enqueue = feed_tasks.enqueue_regional_pull if source.module == "regional" else feed_tasks.enqueue_pull
            await asyncio.to_thread(enqueue, key, "manual", principal.user_id)
    except Exception:
        await session.rollback()
        logger.warning("could not enqueue a manual feed run", extra={"source_key": key}, exc_info=True)
        raise ApiError(503, "unavailable", "The feed run could not be queued; try again later") from None
    await session.commit()
    return QueuedOut(queued=True)


@router.get("/{key}/runs", response_model=list[FeedRunOut])
async def list_runs(
    key: FeedKey,
    limit: Limit = 50,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("feeds:read")),
) -> list[FeedRunOut]:
    source = await _get_source(session, key)
    rows = await session.execute(
        select(FeedRun)
        .where(FeedRun.source_id == source.id)
        .order_by(FeedRun.started_at.desc(), FeedRun.id.desc())
        .limit(limit)
    )
    return [FeedRunOut.model_validate(run) for run in rows.scalars()]
