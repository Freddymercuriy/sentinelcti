"""Module 2 API: breach & credential exposure (docs/API.md "Module 2").

Response rules: ``email`` is decrypted only for callers with ``exposures:read_pii`` (every response that carries full
addresses writes an ``exposure.pii_view`` audit row with the ids and a count, never the addresses); breaches that
are sensitive are replaced by the restricted placeholder for callers without ``exposures:read_sensitive`` (and a
``breach`` filter cannot be used to probe them); descriptions are sanitized HTML.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from collections.abc import Sequence

from fastapi import APIRouter, Depends, Query
from sqlalchemy import ColumnElement, func, not_, or_, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.api.pagination import Cursor, Limit, Page, created_cursor, created_keyset, decode_cursor
from app.core import audit, crypto, privacy
from app.db import get_session
from app.exposure import reset, service, stats, workflow
from app.exposure import tasks as exposure_tasks
from app.exposure.schemas import (
    RESTRICTED_NAME,
    AssetRef,
    BreachOut,
    BulkResetFailure,
    BulkResetRequest,
    BulkResetResult,
    CheckQueued,
    CheckRequest,
    CompleteResetBody,
    ExposureDetail,
    ExposureOut,
    ExposureStats,
    ExposureStatus,
    MonitoredDomain,
    ResetBody,
    Severity,
    TimelineEntry,
    TransitionRequest,
)
from app.models import Asset, AuditLog, Breach, Exposure, ProcessingRecord, utcnow
from app.security.deps import require
from app.security.rbac import Principal

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/exposures", tags=["exposures"])

CHECK_IN_PROGRESS_WINDOW = dt.timedelta(minutes=15)
MAX_DOMAINS = 500
TIMELINE_LIMIT = 500


def _is_sensitive() -> ColumnElement[bool]:
    # ``exposures.sensitive`` is a copy taken at detection time; HIBP can flag a breach sensitive later.
    return or_(Exposure.sensitive.is_(True), Breach.is_sensitive.is_(True))


def _rows_stmt():
    return (
        select(Exposure, Asset.value, Breach)
        .join(Asset, Asset.id == Exposure.asset_id)
        .join(Breach, Breach.name == Exposure.breach_name)
    )


async def _shape(
    session: AsyncSession, principal: Principal, rows: Sequence[tuple[Exposure, str, Breach]]
) -> list[ExposureOut]:
    show_pii = principal.has("exposures:read_pii")
    show_sensitive = principal.has("exposures:read_sensitive")
    out: list[ExposureOut] = []
    for exposure, asset_value, breach in rows:
        email = (
            await crypto.decrypt_pii(exposure.email_ciphertext, context=service.EMAIL_CONTEXT)
            if show_pii
            else exposure.email_masked
        )
        restricted = (exposure.sensitive or breach.is_sensitive) and not show_sensitive
        out.append(
            ExposureOut(
                id=exposure.id,
                email=email,
                email_masked=exposure.email_masked,
                asset=AssetRef(id=exposure.asset_id, value=asset_value),
                breach=BreachOut.restricted() if restricted else BreachOut.from_model(breach),
                status=exposure.status,
                severity=exposure.severity,
                risk_score=exposure.risk_score,
                first_detected_at=exposure.first_detected_at,
                assignee_id=exposure.assignee_id,
                reset_provider=exposure.reset_provider,
                reset_ref=exposure.reset_ref,
                reset_requested_at=exposure.reset_requested_at,
                reset_completed_at=exposure.reset_completed_at,
                accepted_until=exposure.accepted_until,
                closed_at=exposure.closed_at,
            )
        )
    if show_pii and out:
        await audit.record(
            session,
            action="exposure.pii_view",
            actor=principal,
            target_type="exposure",
            target_id=str(out[0].id) if len(out) == 1 else None,
            details={"ids": [str(o.id) for o in out], "count": len(out)},
        )
    return out


async def _row(session: AsyncSession, exposure_id: uuid.UUID, *, lock: bool = False) -> tuple[Exposure, str, Breach]:
    stmt = _rows_stmt().where(Exposure.id == exposure_id)
    if lock:
        stmt = stmt.with_for_update(of=Exposure)
    row = (await session.execute(stmt)).first()
    if row is None:
        raise ApiError(404, "not_found", "Exposure not found")
    exposure, asset_value, breach = row
    return exposure, asset_value, breach


async def _one(session: AsyncSession, principal: Principal, row: tuple[Exposure, str, Breach]) -> ExposureOut:
    await session.flush()
    (out,) = await _shape(session, principal, [row])
    return out


# --------------------------------------------------------------------------- reads (static paths first)


@router.get("", response_model=Page[ExposureOut])
async def list_exposures(
    status: ExposureStatus | None = None,
    asset_id: uuid.UUID | None = None,
    breach: str | None = Query(default=None, max_length=100),
    severity: Severity | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("exposures:read")),
) -> Page[ExposureOut]:
    stmt = _rows_stmt().order_by(Exposure.first_detected_at.desc(), Exposure.id.desc()).limit(limit + 1)
    if status:
        stmt = stmt.where(Exposure.status == status)
    if asset_id:
        stmt = stmt.where(Exposure.asset_id == asset_id)
    if severity:
        stmt = stmt.where(Exposure.severity == severity)
    if breach:
        if principal.has("exposures:read_sensitive"):
            stmt = stmt.where(Exposure.breach_name == breach)
        elif breach == RESTRICTED_NAME:
            stmt = stmt.where(_is_sensitive())
        else:
            stmt = stmt.where(Exposure.breach_name == breach, not_(_is_sensitive()))
    keyset = created_keyset(decode_cursor(cursor), Exposure.first_detected_at, Exposure.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = [(exposure, asset_value, row_breach) for exposure, asset_value, row_breach in await session.execute(stmt)]
    next_cursor = None
    if len(rows) > limit:
        last = rows[limit - 1][0]
        next_cursor = created_cursor(last.first_detected_at, last.id)
    items = await _shape(session, principal, rows[:limit])
    await session.commit()  # persists the pii_view audit row, if any
    return Page(items=items, next_cursor=next_cursor)


@router.get("/stats", response_model=ExposureStats)
async def exposure_stats(
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("exposures:read")),
) -> ExposureStats:
    return await stats.exposure_stats(session, utcnow(), include_sensitive=principal.has("exposures:read_sensitive"))


@router.get("/domains", response_model=list[MonitoredDomain])
async def monitored_domains(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("exposures:read")),
) -> list[MonitoredDomain]:
    assets = (
        await session.execute(
            select(Asset.id, Asset.value, Asset.verified_at, Asset.monitor_hibp)
            .where(*service.monitorable_conditions())
            .order_by(Asset.value)
            .limit(MAX_DOMAINS)
        )
    ).all()
    if not assets:
        return []
    refs = [str(a.id) for a in assets]
    latest = await session.execute(
        select(
            ProcessingRecord.subject_ref,
            ProcessingRecord.started_at,
            ProcessingRecord.finished_at,
            ProcessingRecord.outcome,
        )
        .where(
            ProcessingRecord.check_type == service.CHECK_TYPE,
            ProcessingRecord.subject_type == "asset",
            ProcessingRecord.subject_ref.in_(refs),
        )
        .ext(distinct_on(ProcessingRecord.subject_ref))
        .order_by(ProcessingRecord.subject_ref, ProcessingRecord.started_at.desc())
    )
    last = {ref: (finished or started, outcome) for ref, started, finished, outcome in latest}
    counts = await session.execute(
        select(Exposure.asset_id, func.count())
        .where(Exposure.status.in_(workflow.OPEN_STATUSES), Exposure.asset_id.in_([a.id for a in assets]))
        .group_by(Exposure.asset_id)
    )
    open_counts = {asset_id: count for asset_id, count in counts}
    return [
        MonitoredDomain(
            asset_id=a.id,
            domain=a.value,
            verified=a.verified_at is not None,
            monitor_hibp=a.monitor_hibp,
            last_checked_at=last.get(str(a.id), (None, None))[0],
            last_outcome=last.get(str(a.id), (None, None))[1],
            open_exposures=open_counts.get(a.id, 0),
        )
        for a in assets
    ]


# --------------------------------------------------------------------------- actions with static paths


@router.post("/check", status_code=202, response_model=CheckQueued)
async def request_check(
    body: CheckRequest,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("exposures:check")),
) -> CheckQueued:
    asset = await session.get(Asset, body.asset_id)
    if asset is None:
        raise ApiError(404, "not_found", "Asset not found")
    if not service.is_monitorable(asset):
        raise ApiError(422, "not_monitorable", "HIBP checks need a verified domain asset with HIBP monitoring enabled")
    running = await session.scalar(
        select(ProcessingRecord.id)
        .where(
            ProcessingRecord.check_type == service.CHECK_TYPE,
            ProcessingRecord.subject_type == "asset",
            ProcessingRecord.subject_ref == str(asset.id),
            ProcessingRecord.outcome == "running",
            ProcessingRecord.started_at >= utcnow() - CHECK_IN_PROGRESS_WINDOW,
        )
        .limit(1)
    )
    if running is not None:
        raise ApiError(409, "check_in_progress", "A check of this domain is already queued or running")
    basis = privacy.ProcessingBasis.model_validate(body.model_dump(exclude={"asset_id"}))
    record = await privacy.open_record(
        session,
        check_type=service.CHECK_TYPE,
        subject_type="asset",
        subject_ref=str(asset.id),
        basis=basis,
        performed_by=principal.user_id,
        performed_by_system=None if principal.user_id else principal.display,
    )
    await audit.record(
        session,
        action="exposure.check_requested",
        actor=principal,
        target_type="asset",
        target_id=str(asset.id),
        details={"processing_record_id": str(record.id), "lawful_basis": basis.lawful_basis, "domain": asset.value},
    )
    await session.commit()
    try:
        exposure_tasks.enqueue_check(asset.id, record.id)
    except Exception:
        logger.exception("could not enqueue the HIBP check", extra={"processing_record_id": str(record.id)})
        await privacy.close_record(session, record, outcome="failed", result_summary={"error": "enqueue_failed"})
        await session.commit()
        raise ApiError(503, "unavailable", "The check could not be queued; try again later") from None
    return CheckQueued(processing_record_id=record.id)


@router.post("/bulk-reset", response_model=BulkResetResult)
async def bulk_reset(
    body: BulkResetRequest,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("exposures:reset_bulk")),
) -> BulkResetResult:
    found = (await session.execute(select(Exposure).where(Exposure.id.in_(body.ids)).with_for_update())).scalars()
    exposures = {e.id: e for e in found}
    requested: list[uuid.UUID] = []
    failed: list[BulkResetFailure] = []
    for exposure_id in body.ids:
        exposure = exposures.get(exposure_id)
        if exposure is None:
            failed.append(BulkResetFailure(id=exposure_id, error="not_found"))
            continue
        try:
            await reset.request_reset(session, exposure, provider=body.provider, actor=principal, note=body.reason)
        except ApiError as exc:
            failed.append(BulkResetFailure(id=exposure_id, error=exc.code))
        except reset.ResetFailed as exc:
            failed.append(BulkResetFailure(id=exposure_id, error=exc.code))
        else:
            requested.append(exposure_id)
    await audit.record(
        session,
        action="exposure.bulk_reset",
        actor=principal,
        target_type="exposure",
        details={
            "provider": body.provider,
            "requested": len(requested),
            "failed": len(failed),
            "reason": workflow.mask_emails(body.reason),
        },
    )
    await session.commit()
    return BulkResetResult(requested=requested, failed=failed)


# --------------------------------------------------------------------------- one exposure


@router.get("/{exposure_id}", response_model=ExposureDetail)
async def get_exposure(
    exposure_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("exposures:read")),
) -> ExposureDetail:
    row = await _row(session, exposure_id)
    audit_rows = (
        await session.execute(
            select(AuditLog)
            .where(AuditLog.target_type == "exposure", AuditLog.target_id == str(exposure_id))
            .order_by(AuditLog.id)
            .limit(TIMELINE_LIMIT)
        )
    ).scalars()
    timeline = [
        TimelineEntry(ts=a.ts, action=a.action, actor_display=a.actor_display, outcome=a.outcome, details=a.details)
        for a in audit_rows
    ]
    base = await _one(session, principal, row)
    await session.commit()
    return ExposureDetail(**base.model_dump(), score_breakdown=row[0].score_breakdown, timeline=timeline)


@router.post("/{exposure_id}/transition", response_model=ExposureOut)
async def transition_exposure(
    exposure_id: uuid.UUID,
    body: TransitionRequest,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("exposures:workflow")),
) -> ExposureOut:
    row = await _row(session, exposure_id, lock=True)
    await workflow.transition(
        session, row[0], to=body.to, actor=principal, note=body.note, accepted_until=body.accepted_until
    )
    out = await _one(session, principal, row)
    await session.commit()
    return out


@router.post("/{exposure_id}/reset", response_model=ExposureOut)
async def request_reset(
    exposure_id: uuid.UUID,
    body: ResetBody,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("exposures:reset")),
) -> ExposureOut:
    row = await _row(session, exposure_id, lock=True)
    try:
        await reset.request_reset(session, row[0], provider=body.provider, actor=principal, note=body.note)
    except reset.ResetFailed:
        await session.commit()  # keeps the outcome=error audit row; the exposure itself is unchanged
        raise ApiError(502, "reset_failed", "The password reset provider could not complete the request") from None
    out = await _one(session, principal, row)
    await session.commit()
    return out


@router.post("/{exposure_id}/reset/complete", response_model=ExposureOut)
async def complete_reset(
    exposure_id: uuid.UUID,
    body: CompleteResetBody,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("exposures:workflow")),
) -> ExposureOut:
    row = await _row(session, exposure_id, lock=True)
    await reset.complete_reset(session, row[0], actor=principal, note=body.note)
    out = await _one(session, principal, row)
    await session.commit()
    return out
