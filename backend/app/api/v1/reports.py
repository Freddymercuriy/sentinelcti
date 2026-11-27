"""Report definitions (scheduled CSV/PDF reports) and generated reports.

* ``/report-definitions``: CRUD; ``schedule_cron`` (croniter) and ``timezone`` (zoneinfo) are validated at save
  time and ``next_run_at`` is computed in the definition's timezone and stored in UTC.
* ``POST /reports/generate``: creates a ``pending`` report and enqueues ``sentinel.reports.generate`` -> 202.
* ``GET /reports``: ``Page`` newest first. ``GET /reports/{id}/download``: the stored file as an attachment
  (``nosniff``), 404 when missing or expired, audited as ``report.download``.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.api.pagination import Cursor, Limit, Page, created_cursor, created_keyset, decode_cursor
from app.core import audit
from app.db import get_session
from app.models import NotificationChannel, Report, ReportDefinition, utcnow
from app.reports import schedule, service, storage
from app.reports import tasks as report_tasks
from app.reports.schemas import (
    GenerateIn,
    GenerateOut,
    ReportDefinitionIn,
    ReportDefinitionOut,
    ReportFormat,
    ReportOut,
    ReportType,
)
from app.security.deps import require
from app.security.rbac import Principal

logger = logging.getLogger(__name__)

router = APIRouter(tags=["reports"])

MEDIA_TYPES = {"pdf": "application/pdf", "csv": "text/csv; charset=utf-8"}


async def _definition(session: AsyncSession, definition_id: uuid.UUID) -> ReportDefinition:
    definition = await session.get(ReportDefinition, definition_id)
    if definition is None:
        raise ApiError(404, "not_found", "Report definition not found")
    return definition


async def _check(session: AsyncSession, body: ReportDefinitionIn, definition_id: uuid.UUID | None = None) -> None:
    stmt = select(ReportDefinition.id).where(ReportDefinition.name == body.name)
    if definition_id is not None:
        stmt = stmt.where(ReportDefinition.id != definition_id)
    if await session.scalar(stmt):
        raise ApiError(409, "conflict", "A report definition with this name already exists")
    if body.recipient_channel_ids:
        known = set(
            (
                await session.execute(
                    select(NotificationChannel.id).where(NotificationChannel.id.in_(body.recipient_channel_ids))
                )
            ).scalars()
        )
        unknown = [str(c) for c in body.recipient_channel_ids if c not in known]
        if unknown:
            raise ApiError(
                422,
                "validation_error",
                "Unknown recipient channel",
                details=[
                    {"loc": ["body", "recipient_channel_ids"], "msg": "unknown channel id", "type": "value_error"}
                ],
            )


def _apply(definition: ReportDefinition, body: ReportDefinitionIn) -> None:
    definition.name = body.name
    definition.report_type = body.report_type
    definition.format = body.format
    definition.schedule_cron = body.schedule_cron
    definition.timezone = body.timezone
    definition.filters = body.filters.model_dump(exclude_none=True)
    definition.recipient_channel_ids = list(body.recipient_channel_ids)
    definition.enabled = body.enabled
    definition.next_run_at = (
        schedule.next_run(body.schedule_cron, body.timezone, utcnow()) if body.schedule_cron and body.enabled else None
    )


def _summary(definition: ReportDefinition) -> dict[str, Any]:
    return {
        "name": definition.name,
        "report_type": definition.report_type,
        "format": definition.format,
        "schedule_cron": definition.schedule_cron,
        "timezone": definition.timezone,
        "filters": dict(definition.filters or {}),
        "recipient_channel_ids": [str(c) for c in definition.recipient_channel_ids or []],
        "enabled": definition.enabled,
    }


# --------------------------------------------------------------------------- report definitions


@router.get("/report-definitions", response_model=list[ReportDefinitionOut])
async def list_definitions(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("reports:read")),
) -> list[ReportDefinitionOut]:
    rows = (await session.execute(select(ReportDefinition).order_by(ReportDefinition.name))).scalars()
    return [ReportDefinitionOut.from_model(d) for d in rows]


@router.post("/report-definitions", status_code=201, response_model=ReportDefinitionOut)
async def create_definition(
    body: ReportDefinitionIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("reports:write")),
) -> ReportDefinitionOut:
    await _check(session, body)
    definition = ReportDefinition(id=uuid.uuid4(), created_by=principal.user_id)
    _apply(definition, body)
    session.add(definition)
    await session.flush()
    await audit.record(
        session,
        action="report_definition.create",
        actor=principal,
        target_type="report_definition",
        target_id=str(definition.id),
        details=_summary(definition),
    )
    await session.commit()
    return ReportDefinitionOut.from_model(definition)


@router.put("/report-definitions/{definition_id}", response_model=ReportDefinitionOut)
async def update_definition(
    definition_id: uuid.UUID,
    body: ReportDefinitionIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("reports:write")),
) -> ReportDefinitionOut:
    definition = await _definition(session, definition_id)
    await _check(session, body, definition.id)
    before = _summary(definition)
    _apply(definition, body)
    after = _summary(definition)
    await audit.record(
        session,
        action="report_definition.update",
        actor=principal,
        target_type="report_definition",
        target_id=str(definition.id),
        details={"changes": {k: {"from": before[k], "to": v} for k, v in after.items() if before[k] != v}},
    )
    await session.commit()
    await session.refresh(definition)
    return ReportDefinitionOut.from_model(definition)


@router.delete("/report-definitions/{definition_id}", status_code=204, response_class=Response)
async def delete_definition(
    definition_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("reports:write")),
) -> Response:
    definition = await _definition(session, definition_id)
    await audit.record(
        session,
        action="report_definition.delete",
        actor=principal,
        target_type="report_definition",
        target_id=str(definition.id),
        details={"name": definition.name, "report_type": definition.report_type},
    )
    await session.delete(definition)
    await session.commit()
    return Response(status_code=204)


# --------------------------------------------------------------------------- reports


@router.post("/reports/generate", status_code=202, response_model=GenerateOut)
async def generate_report(
    body: GenerateIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("reports:write")),
) -> GenerateOut:
    report = await service.create_report(
        session,
        report_type=body.report_type,
        fmt=body.format,
        period_start=body.period_start,
        period_end=body.period_end,
        generated_by=principal.user_id,
    )
    await audit.record(
        session,
        action="report.generate",
        actor=principal,
        target_type="report",
        target_id=str(report.id),
        details={
            "report_type": report.report_type,
            "format": report.format,
            "period_start": report.period_start.isoformat() if report.period_start else None,
            "period_end": report.period_end.isoformat() if report.period_end else None,
        },
    )
    await session.commit()
    try:
        report_tasks.enqueue_generate(report.id)
    except Exception:  # the scheduler generates reports left pending (service.STALE_PENDING)
        logger.warning("could not enqueue report generation", extra={"report_id": str(report.id)}, exc_info=True)
    return GenerateOut(report_id=report.id)


@router.get("/reports", response_model=Page[ReportOut])
async def list_reports(
    report_type: ReportType | None = None,
    format: ReportFormat | None = None,
    status: str | None = Query(default=None, pattern="^(pending|done|failed)$"),
    definition_id: uuid.UUID | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("reports:read")),
) -> Page[ReportOut]:
    stmt = select(Report).order_by(Report.created_at.desc(), Report.id.desc()).limit(limit + 1)
    if report_type:
        stmt = stmt.where(Report.report_type == report_type)
    if format:
        stmt = stmt.where(Report.format == format)
    if status:
        stmt = stmt.where(Report.status == status)
    if definition_id:
        stmt = stmt.where(Report.definition_id == definition_id)
    keyset = created_keyset(decode_cursor(cursor), Report.created_at, Report.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = list((await session.execute(stmt)).scalars())
    next_cursor = created_cursor(rows[limit - 1].created_at, rows[limit - 1].id) if len(rows) > limit else None
    return Page(items=[ReportOut.from_model(r) for r in rows[:limit]], next_cursor=next_cursor)


@router.get("/reports/{report_id}/download", response_class=FileResponse)
async def download_report(
    report_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("reports:read")),
) -> FileResponse:
    report = await session.get(Report, report_id)
    if report is None or report.status != "done" or not report.storage_key or report.expires_at <= utcnow():
        raise ApiError(404, "not_found", "Report not found or expired")
    try:
        path = storage.resolve(report.storage_key)
    except storage.UnsafePath:
        logger.warning("report storage key outside the storage root", extra={"report_id": str(report.id)})
        raise ApiError(404, "not_found", "Report not found or expired") from None
    if not path.is_file():
        raise ApiError(404, "not_found", "Report not found or expired")
    await audit.record(
        session,
        action="report.download",
        actor=principal,
        target_type="report",
        target_id=str(report.id),
        details={"report_type": report.report_type, "format": report.format, "sha256": report.sha256},
    )
    await session.commit()
    period = report.period_end or report.created_at
    return FileResponse(
        path,
        media_type=MEDIA_TYPES[report.format],
        filename=f"sentinelcti-{report.report_type}-{period:%Y%m%d}.{report.format}",
        content_disposition_type="attachment",
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )
