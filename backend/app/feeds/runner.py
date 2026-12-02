"""Feed runner: executes one run of one feed source (see ``app/feeds/base.py`` for the contract).

    lock -> source checks -> processing record + feed_run (committed) -> per batch: sinks, counters and
    cursor in one transaction -> success/failure accounting -> realtime ``feed.run_finished``

Connector and sink errors never propagate out of ``run_feed``; they end the run as ``failed`` (or
``partial`` when earlier batches already committed) with a sanitized error.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import re
import time
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import quote

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core import integrations
from app.core.events import emit, publish_realtime
from app.core.http import outbound_client, redact_url
from app.core.privacy import ProcessingBasis, close_record, open_record
from app.db import get_sessionmaker
from app.feeds import base
from app.feeds.locks import source_lock
from app.models import FeedRun, FeedSource, ProcessingRecord, utcnow

if TYPE_CHECKING:
    import httpx

logger = logging.getLogger(__name__)

# "refused": a worker that must not run this source's connector (e.g. an onion source outside the darkweb worker)
OutcomeStatus = Literal["success", "partial", "failed", "disabled", "missing_key", "locked", "not_found", "refused"]
# processing_records.check_type per feed_sources.module (Module 8 runs are "regional_watch"; onion: "darkweb_watch")
CHECK_TYPE_BY_MODULE = {"intel": "feed_ingest", "regional": "regional_watch"}
CHECK_TYPE_BY_CONNECTOR = {"onion": "darkweb_watch"}
TRIGGERS = ("schedule", "manual")
MAX_ERROR_LENGTH = 500
MAX_BACKOFF_SECONDS = 7 * 86400  # a source-requested back-off (e.g. Telegram FLOOD_WAIT) is capped at a week
REDACTED = "[REDACTED]"
ABANDONED_ERROR = "run abandoned: the worker stopped before the run finished"
_URL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>]+")


class FeedRunError(Exception):
    """Runner-level configuration problem (no connector or sink registered)."""


@dataclass(frozen=True)
class RunOutcome:
    source_key: str
    status: OutcomeStatus
    run_id: uuid.UUID | None = None
    fetched: int = 0
    created: int = 0
    updated: int = 0
    rejected: int = 0
    allowlisted: int = 0
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["run_id"] = str(self.run_id) if self.run_id else None
        return data


def sanitize_error(exc: BaseException, *, secrets: Iterable[str | None] = ()) -> str:
    """``Type: message`` on one line, URLs without query strings, secrets scrubbed, at most 500 chars."""
    message = " ".join(str(exc).split())
    result = f"{type(exc).__name__}: {message}" if message else type(exc).__name__
    result = _URL.sub(lambda m: redact_url(m.group(0)), result)
    for secret in secrets:
        if secret:
            for form in {secret, quote(secret, safe="")}:
                result = result.replace(form, REDACTED)
    return result[:MAX_ERROR_LENGTH]


async def run_feed(
    key: str,
    *,
    trigger: str = "schedule",
    triggered_by: uuid.UUID | None = None,
    client: httpx.AsyncClient | None = None,
    now: dt.datetime | None = None,
    connector: base.Connector | None = None,
) -> RunOutcome:
    """Run one feed source now and return what happened.

    ``connector`` replaces the registered connector for an *auxiliary* run (e.g. the NVD KEV backfill): it
    holds the source lock and gets its own processing record and run row, but never touches the source's
    cursor, schedule or health counters and emits no ``feed.failed``.
    """
    if trigger not in TRIGGERS:
        raise ValueError("trigger must be 'schedule' or 'manual'")
    now = now or utcnow()
    async with source_lock(key) as acquired:
        if not acquired:
            logger.info("feed run skipped: source is already running", extra={"source_key": key})
            return RunOutcome(key, "locked")
        async with get_sessionmaker()() as session:
            return await _run(
                session, key, trigger=trigger, triggered_by=triggered_by, client=client, now=now, override=connector
            )


async def _run(
    session: AsyncSession,
    key: str,
    *,
    trigger: str,
    triggered_by: uuid.UUID | None,
    client: httpx.AsyncClient | None,
    now: dt.datetime,
    override: base.Connector | None,
) -> RunOutcome:
    source = await session.scalar(select(FeedSource).where(FeedSource.key == key))
    if source is None:
        return RunOutcome(key, "not_found")
    if not source.enabled:
        return RunOutcome(key, "disabled")
    api_key, config = await _credentials(session, source)
    if source.requires_key and not api_key:
        return RunOutcome(key, "missing_key")
    try:
        basis = ProcessingBasis(
            lawful_basis=source.lawful_basis,
            purpose=source.purpose,
            lia_ref=source.lia_ref or get_settings().default_lia_ref,
        )
    except ValueError as exc:
        logger.error("feed source has no valid lawful basis; not running", extra={"source_key": key})
        return RunOutcome(key, "failed", error=sanitize_error(exc))

    await _close_abandoned_runs(session, source.id, now)
    record = await open_record(
        session,
        check_type=CHECK_TYPE_BY_CONNECTOR.get(source.connector)
        or CHECK_TYPE_BY_MODULE.get(source.module, "feed_ingest"),
        subject_type="feed_source",
        subject_ref=key,
        basis=basis,
        performed_by=triggered_by,
        performed_by_system=None if triggered_by else "scheduler",
    )
    run = FeedRun(
        source_id=source.id,
        processing_record_id=record.id,
        trigger=trigger,
        triggered_by=triggered_by,
        status="running",
        started_at=now,
    )
    session.add(run)
    await session.commit()

    auxiliary = override is not None
    extra_secrets: dict[str, str | None] = {}
    started = time.monotonic()
    committed_batches = 0
    http = client or outbound_client()
    stream: Any = None
    try:
        base.load_plugins()  # sinks register on import, also for auxiliary (override) runs
        impl = override if override is not None else _registered_connector(source.connector)
        extra_secrets = await _extra_secrets(session, impl)
        ctx = base.FeedContext(
            source_key=key,
            cursor=dict(source.cursor or {}),
            api_key=api_key,
            config=config,
            client=http,
            now=now,
            default_confidence=source.default_confidence,
            run_id=run.id,
            source_config=dict(source.config or {}),
            secrets=extra_secrets,
        )
        stream = impl.fetch(ctx)
        async for batch in stream:
            counts = await _apply_batch(base.SinkContext(session=session, source=source, run=run, now=now), batch)
            run.fetched += batch.fetched_count
            run.created += counts.created
            run.updated += counts.updated
            run.rejected += counts.rejected
            run.allowlisted += counts.allowlisted
            if batch.stats:
                run.stats = _merge_stats(run.stats, batch.stats)
            if batch.cursor is not None and not auxiliary:
                source.cursor = dict(batch.cursor)
            await session.commit()
            committed_batches += 1
    except Exception as exc:
        await session.rollback()
        return await _finish_failed(
            session,
            key,
            source,
            run,
            record,
            exc=exc,
            secrets=[api_key, *secret_forms(extra_secrets.values())],
            now=now,
            started=started,
            committed_batches=committed_batches,
            auxiliary=auxiliary,
        )
    finally:
        await _close_stream(stream)
        if client is None:
            await http.aclose()
    return await _finish_success(
        session, key, source, run, record, now=now, started=started, batches=committed_batches, auxiliary=auxiliary
    )


async def _credentials(session: AsyncSession, source: FeedSource) -> tuple[str | None, dict[str, Any]]:
    """API key (``None`` when absent, disabled or not applicable) and the non-secret integration config."""
    if not source.integration_name:
        return None, {}
    integ = await integrations.get_integration(session, source.integration_name)
    if integ is None or not integ.enabled:
        return None, {}
    return await integrations.get_secret(session, source.integration_name), dict(integ.config or {})


async def _extra_secrets(session: AsyncSession, impl: Any) -> dict[str, str | None]:
    """Secrets of the extra integrations a connector declares (``integrations`` class attribute)."""
    names = tuple(getattr(impl, "integrations", ()) or ())
    return {name: await integrations.get_secret(session, name) for name in names}


def secret_forms(values: Iterable[str | None]) -> list[str]:
    """Each secret plus the string leaves of JSON secrets (e.g. an api_hash inside a credentials object)."""
    out: list[str] = []
    for value in values:
        if not value:
            continue
        out.append(value)
        try:
            data = json.loads(value)
        except ValueError:
            continue
        if isinstance(data, dict):
            out.extend(v for v in data.values() if isinstance(v, str) and len(v) >= 6)
    return out


def _retry_after(exc: BaseException) -> int | None:
    value = getattr(exc, "retry_after_seconds", None)
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return min(value, MAX_BACKOFF_SECONDS)
    return None


def _registered_connector(connector: str) -> base.Connector:
    cls = base.CONNECTORS.get(connector)
    if cls is None:
        raise FeedRunError(f"no connector registered for feed source connector '{connector}'")
    return cls()


async def _apply_batch(ctx: base.SinkContext, batch: base.Batch) -> base.SinkCounts:
    total = base.SinkCounts()
    for kind in base.SINK_ORDER:
        items = batch.items(kind)
        if not items:
            continue
        sink = base.SINKS.get(kind)
        if sink is None:
            raise FeedRunError(f"no sink registered for {kind} observations")
        total += await sink(ctx, items)
    return total


async def _close_abandoned_runs(session: AsyncSession, source_id: uuid.UUID, now: dt.datetime) -> None:
    """We hold the source lock, so any run still marked ``running`` belongs to a worker that died."""
    running = (FeedRun.source_id == source_id, FeedRun.status == "running")
    await session.execute(
        update(ProcessingRecord)
        .where(ProcessingRecord.id.in_(select(FeedRun.processing_record_id).where(*running)))
        .values(outcome="failed", finished_at=now)
    )
    result = await session.execute(
        update(FeedRun).where(*running).values(status="failed", error=ABANDONED_ERROR, finished_at=now)
    )
    closed = int(getattr(result, "rowcount", 0) or 0)
    if closed:
        logger.warning("closed abandoned feed runs", extra={"source_id": str(source_id), "count": closed})


async def _close_stream(stream: Any) -> None:
    aclose = getattr(stream, "aclose", None)
    if aclose is None:
        return
    try:
        await aclose()
    except Exception:
        logger.warning("connector stream did not close cleanly", exc_info=True)


def _finished_at(now: dt.datetime, started: float) -> dt.datetime:
    return now + dt.timedelta(seconds=time.monotonic() - started)


def _merge_stats(current: dict[str, Any] | None, new: dict[str, int]) -> dict[str, int]:
    merged = {str(k): int(v) for k, v in (current or {}).items()}
    for key, value in new.items():
        if isinstance(value, int) and not isinstance(value, bool):
            merged[key] = merged.get(key, 0) + value
    return merged


def _summary(run: FeedRun, **extra: Any) -> dict[str, Any]:
    stats = {f"stat_{k}": v for k, v in (run.stats or {}).items() if isinstance(v, int)}
    return {
        "fetched": run.fetched,
        "created": run.created,
        "updated": run.updated,
        "rejected": run.rejected,
        "allowlisted": run.allowlisted,
        **stats,
        **extra,
    }


def _outcome(key: str, run: FeedRun, status: OutcomeStatus, error: str | None = None) -> RunOutcome:
    return RunOutcome(
        source_key=key,
        status=status,
        run_id=run.id,
        fetched=run.fetched,
        created=run.created,
        updated=run.updated,
        rejected=run.rejected,
        allowlisted=run.allowlisted,
        error=error,
    )


async def _announce(outcome: RunOutcome) -> None:
    await publish_realtime(
        "feed.run_finished",
        {
            "source_key": outcome.source_key,
            "status": outcome.status,
            "created": outcome.created,
            "updated": outcome.updated,
        },
    )


async def _finish_success(
    session: AsyncSession,
    key: str,
    source: FeedSource,
    run: FeedRun,
    record: ProcessingRecord,
    *,
    now: dt.datetime,
    started: float,
    batches: int,
    auxiliary: bool,
) -> RunOutcome:
    run.status = "success"
    run.finished_at = _finished_at(now, started)
    if not auxiliary:
        source.last_run_at = now
        source.last_success_at = now
        source.consecutive_failures = 0
        source.next_run_at = None
    await close_record(session, record, outcome="success", result_summary=_summary(run, batches=batches))
    await session.commit()
    outcome = _outcome(key, run, "success")
    # Counts are nested: "created" is a reserved LogRecord attribute and would raise once INFO is enabled.
    logger.info("feed run finished", extra={"source_key": key, "run_id": str(run.id), "counts": _summary(run)})
    await _announce(outcome)
    return outcome


async def _finish_failed(
    session: AsyncSession,
    key: str,
    source: FeedSource,
    run: FeedRun,
    record: ProcessingRecord,
    *,
    exc: Exception,
    secrets: list[str | None],
    now: dt.datetime,
    started: float,
    committed_batches: int,
    auxiliary: bool,
) -> RunOutcome:
    error = sanitize_error(exc, secrets=secrets)
    status: Literal["partial", "failed"] = "partial" if committed_batches else "failed"
    for obj in (source, run, record):  # expired by the rollback; reload the committed state
        await session.refresh(obj)
    run.status = status
    run.error = error
    run.finished_at = _finished_at(now, started)
    if not auxiliary:
        source.consecutive_failures += 1
        source.last_run_at = now
        if (retry_after := _retry_after(exc)) is not None:
            source.next_run_at = now + dt.timedelta(seconds=retry_after)
    await close_record(
        session,
        record,
        outcome=status,
        result_summary=_summary(run, batches=committed_batches, error_type=type(exc).__name__),
    )
    if not auxiliary:
        await emit(
            session,
            "feed.failed",
            entity_type="feed_run",
            entity_id=run.id,
            payload={
                "source_key": key,
                "run_id": str(run.id),
                "consecutive_failures": source.consecutive_failures,
                "error": error,
            },
        )
    await session.commit()
    logger.warning(
        "feed run failed", extra={"source_key": key, "run_id": str(run.id), "status": status, "error": error}
    )
    outcome = _outcome(key, run, status, error)
    await _announce(outcome)
    return outcome
