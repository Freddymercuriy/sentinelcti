"""Report generation service.

* ``create_report``: a ``pending`` row with its period (default: the 7 days before now) and ``expires_at`` =
  created + the ``reports`` retention days (``retention_policies``, default 90).
* ``generate_report(report_id)``: locks the row (``FOR UPDATE SKIP LOCKED``) so a report is generated once,
  opens a ``report_generation`` processing record (system basis; ``performed_by`` = the requesting user, or the
  scheduler), builds and renders the data, stores the file with its SHA-256 and marks it ``done`` (or ``failed``
  with a sanitized error). Reports of a definition are then delivered to its ``recipient_channel_ids``.
* ``run_schedule``: generates due definitions (cron in the definition's timezone), advances ``last_run_at`` /
  ``next_run_at``, and picks up ad-hoc reports left ``pending`` (e.g. a lost Celery message).

Delivery: e-mail gets the authenticated link ``{public_base_url}/reports/{id}`` and, only when
``filters["attach"]`` is set and the file is at most 5 MB, the file itself; Slack, webhook and Splunk get a
link message; syslog gets a CEF ``report.ready`` event.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import logging
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import audit, privacy
from app.db import get_sessionmaker
from app.models import NotificationChannel, Report, ReportDefinition, RetentionPolicy, utcnow
from app.outputs.delivery import send_via_channel
from app.outputs.messages import report_message
from app.outputs.sanitize import sanitize_error
from app.reports import generators, render, schedule, storage

logger = logging.getLogger(__name__)

MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024
DEFAULT_RETENTION_DAYS = 90
STALE_PENDING = dt.timedelta(minutes=5)
SCHEDULE_BATCH = 20
SYSTEM_ACTOR = "report-scheduler"
MIME_TYPES = {"pdf": "application/pdf", "csv": "text/csv"}


async def retention_days(session: AsyncSession) -> int:
    days = await session.scalar(select(RetentionPolicy.retention_days).where(RetentionPolicy.data_class == "reports"))
    return int(days or DEFAULT_RETENTION_DAYS)


def period_days(filters: dict[str, Any] | None) -> dt.timedelta:
    days = (filters or {}).get("period_days")
    return dt.timedelta(days=int(days)) if isinstance(days, int) and 1 <= days <= 366 else generators.DEFAULT_PERIOD


async def create_report(
    session: AsyncSession,
    *,
    report_type: str,
    fmt: str,
    period_start: dt.datetime | None = None,
    period_end: dt.datetime | None = None,
    definition_id: uuid.UUID | None = None,
    generated_by: uuid.UUID | None = None,
    now: dt.datetime | None = None,
) -> Report:
    now = now or utcnow()
    end = period_end or now
    report = Report(
        id=uuid.uuid4(),
        definition_id=definition_id,
        report_type=report_type,
        format=fmt,
        status="pending",
        period_start=period_start or end - generators.DEFAULT_PERIOD,
        period_end=end,
        generated_by=generated_by,
        created_at=now,
        expires_at=now + dt.timedelta(days=await retention_days(session)),
    )
    session.add(report)
    await session.flush()
    return report


def _error_text(exc: Exception) -> str:
    if isinstance(exc, OSError) and exc.strerror:
        return sanitize_error(f"storage error: {exc.strerror}")  # never the file system path
    return sanitize_error(exc)


async def generate_report(report_id: uuid.UUID | str, *, now: dt.datetime | None = None) -> str | None:
    rid = uuid.UUID(str(report_id))
    async with get_sessionmaker()() as session:
        report = await session.scalar(select(Report).where(Report.id == rid).with_for_update(skip_locked=True))
        if report is None:
            return None
        if report.status != "pending":
            return report.status
        definition = await session.get(ReportDefinition, report.definition_id) if report.definition_id else None
        filters = dict(definition.filters or {}) if definition else {}
        record = await privacy.open_record(
            session,
            check_type="report_generation",
            subject_type="report",
            subject_ref=str(report.id),
            basis=privacy.system_basis("report_generation"),
            performed_by=report.generated_by,
            performed_by_system=None if report.generated_by else SYSTEM_ACTOR,
        )
        summary: dict[str, Any] = {"report_type": report.report_type, "format": report.format}
        content: bytes | None = None
        try:
            async with session.begin_nested():
                data = await generators.build(
                    session,
                    report.report_type,
                    period_start=report.period_start,
                    period_end=report.period_end,
                    filters=filters,
                    report_id=report.id,
                    generated_at=now or utcnow(),
                )
            content = render.render_pdf(data) if report.format == "pdf" else render.render_csv(data)
            stored = storage.write_report(report.id, report.created_at, report.format, content)
        except Exception as exc:
            logger.warning("report generation failed", extra={"report_id": str(rid), "error": type(exc).__name__})
            report.status, report.error = "failed", _error_text(exc)
            await privacy.close_record(
                session, record, outcome="failed", result_summary={**summary, "error_type": type(exc).__name__}
            )
        else:
            report.status, report.error = "done", None
            report.storage_key, report.sha256, report.size_bytes = stored.key, stored.sha256, stored.size_bytes
            await privacy.close_record(
                session,
                record,
                outcome="success",
                result_summary={**summary, "rows": data.row_count, "size_bytes": stored.size_bytes},
            )
        await session.commit()
        status = report.status
        if status == "done" and definition is not None and definition.recipient_channel_ids:
            await deliver_report(session, report, definition, content)
            await session.commit()
        return status


async def deliver_report(
    session: AsyncSession, report: Report, definition: ReportDefinition, content: bytes | None
) -> list[dict[str, Any]]:
    message = report_message(report, name=definition.name)
    wanted = list(dict.fromkeys(definition.recipient_channel_ids or []))
    rows = (
        await session.execute(
            select(NotificationChannel).where(NotificationChannel.id.in_(wanted), NotificationChannel.enabled.is_(True))
        )
    ).scalars()
    by_id = {c.id: c for c in rows}
    attach = bool((definition.filters or {}).get("attach")) and content is not None
    filename = f"sentinelcti-{report.report_type}-{report.period_end:%Y%m%d}.{report.format}"
    results: list[dict[str, Any]] = []
    for channel_id in wanted:
        channel = by_id.get(channel_id)
        if channel is None:
            continue
        outgoing = message
        if channel.type == "email" and attach and content is not None and len(content) <= MAX_ATTACHMENT_BYTES:
            outgoing = dataclasses.replace(message, attachments=((filename, content, MIME_TYPES[report.format]),))
        outcome = await send_via_channel(channel, outgoing)
        results.append({"channel_id": str(channel.id), "type": channel.type, "ok": outcome.ok, "error": outcome.error})
    await audit.record(
        session,
        action="report.deliver",
        outcome="success" if all(r["ok"] for r in results) else "error",
        actor_type="system",
        actor_id=SYSTEM_ACTOR,
        actor_display="report scheduler",
        target_type="report",
        target_id=str(report.id),
        details={"definition_id": str(definition.id), "channels": results},
    )
    return results


async def run_schedule(*, now: dt.datetime | None = None) -> list[uuid.UUID]:
    """Generate due scheduled definitions and stale pending ad-hoc reports; returns the generated report ids."""
    now = now or utcnow()
    queue: list[uuid.UUID] = []
    async with get_sessionmaker()() as session:
        due = (
            await session.execute(
                select(ReportDefinition)
                .where(
                    ReportDefinition.enabled.is_(True),
                    ReportDefinition.schedule_cron.is_not(None),
                    ReportDefinition.next_run_at <= now,
                )
                .order_by(ReportDefinition.next_run_at, ReportDefinition.id)
                .limit(SCHEDULE_BATCH)
                .with_for_update(skip_locked=True)
            )
        ).scalars()
        for definition in due:
            report = await create_report(
                session,
                report_type=definition.report_type,
                fmt=definition.format,
                definition_id=definition.id,
                period_start=now - period_days(definition.filters),
                period_end=now,
                now=now,
            )
            definition.last_run_at = now
            try:
                definition.next_run_at = schedule.next_run(str(definition.schedule_cron), definition.timezone, now)
            except (ValueError, KeyError):
                logger.warning("invalid report schedule; disabling", extra={"definition_id": str(definition.id)})
                definition.next_run_at = None
            queue.append(report.id)
        stale = (
            await session.execute(
                select(Report.id)
                .where(Report.status == "pending", Report.created_at < now - STALE_PENDING)
                .order_by(Report.created_at)
                .limit(SCHEDULE_BATCH)
                .with_for_update(skip_locked=True)
            )
        ).scalars()
        queue += list(stale)
        await session.commit()
    generated = []
    for report_id in queue:
        if await generate_report(report_id, now=now) is not None:
            generated.append(report_id)
    return generated
