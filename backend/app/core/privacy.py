"""Privacy controls: lawful basis per check (processing records), retention purge.

Every check against an asset or identifier must be wrapped in ``open_record``/``close_record``.
The DB rejects records without a valid basis; ``ProcessingBasis`` validates the same rules earlier so
APIs return a clean 422.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from pathlib import Path
from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import and_, any_, case, delete, exists, func, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models import (
    Alert,
    EventOutbox,
    Exposure,
    FeedRun,
    Ioc,
    LlmCache,
    Notification,
    ProcessingRecord,
    RegionalIncident,
    RegionalItem,
    RegionalItemTombstone,
    RegionalMedia,
    RegionalPublication,
    Report,
    RetentionPolicy,
    utcnow,
)

logger = logging.getLogger(__name__)

# Quarantined images (Module 8, stage 5): the regional_media_files policy may shorten this, never lengthen it, and a
# legal hold does not extend it (strict TTL; the derived rows follow regional_media_derived and honour legal hold).
MEDIA_FILE_MAX_DAYS = 7

LawfulBasis = Literal[
    "consent", "contract", "legal_obligation", "vital_interests", "public_task", "legitimate_interests"
]

SYSTEM_PURPOSES = {
    "feed_ingest": "Threat intelligence collection for network and information security (GDPR Recital 49)",
    "hibp_domain_search": "Detect compromised credentials of employee accounts on organization-owned domains",
    "report_generation": "Security reporting to accountable stakeholders",
    "asm_scan": "Attack surface monitoring of organization-owned network assets",
    "brand_scan": "Detection of look-alike domains impersonating the organization",
    "leak_watch": "Detection of leaked organization data on approved public sources",
    "regional_watch": "Network and information security: regional threat intelligence from published sources",
    "darkweb_watch": "Network and information security: regional threat intelligence from published leak-site listings",
    "media_analysis": "Network and information security: analysis of images attached to published threat reports",
}


class ProcessingBasis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lawful_basis: LawfulBasis
    purpose: str = Field(min_length=10, max_length=500)
    lia_ref: str | None = Field(default=None, max_length=100)
    consent_ref: str | None = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def _references(self) -> ProcessingBasis:
        if self.lawful_basis == "legitimate_interests" and not self.lia_ref:
            raise ValueError("lia_ref (Legitimate Interests Assessment reference) is required for legitimate_interests")
        if self.lawful_basis == "consent" and not self.consent_ref:
            raise ValueError("consent_ref is required when the lawful basis is consent")
        return self


def system_basis(check_type: str) -> ProcessingBasis:
    """Basis for scheduled checks: legitimate interests under the platform's documented LIA."""
    return ProcessingBasis(
        lawful_basis="legitimate_interests",
        purpose=SYSTEM_PURPOSES[check_type],
        lia_ref=get_settings().default_lia_ref,
    )


async def _retention_days(session: AsyncSession, data_class: str, default: int) -> int:
    days = await session.scalar(select(RetentionPolicy.retention_days).where(RetentionPolicy.data_class == data_class))
    return int(days or default)


async def open_record(
    session: AsyncSession,
    *,
    check_type: str,
    subject_type: str,
    subject_ref: str,
    basis: ProcessingBasis,
    performed_by: uuid.UUID | None = None,
    performed_by_system: str | None = None,
    retention_days: int | None = None,
) -> ProcessingRecord:
    if performed_by is None and not performed_by_system:
        raise ValueError("a processing record needs performed_by or performed_by_system")
    days = retention_days or await _retention_days(session, "processing_records", 1095)
    now = utcnow()
    rec = ProcessingRecord(
        check_type=check_type,
        subject_type=subject_type,
        subject_ref=subject_ref,
        lawful_basis=basis.lawful_basis,
        purpose=basis.purpose,
        lia_ref=basis.lia_ref,
        consent_ref=basis.consent_ref,
        performed_by=performed_by,
        performed_by_system=performed_by_system,
        started_at=now,
        outcome="running",
        result_summary={},
        retention_until=now + dt.timedelta(days=days),
    )
    session.add(rec)
    await session.flush()
    return rec


def _check_summary(summary: dict[str, Any]) -> None:
    for key, value in summary.items():
        if isinstance(value, (bool, int, float)) or value is None:
            continue
        if isinstance(value, str) and len(value) <= 200 and "@" not in value:
            continue
        raise ValueError(f"result_summary[{key!r}] must be a count, flag or short code (no personal data)")


async def close_record(
    session: AsyncSession,
    record: ProcessingRecord,
    *,
    outcome: Literal["success", "partial", "failed"],
    result_summary: dict[str, Any] | None = None,
) -> None:
    summary = result_summary or {}
    _check_summary(summary)
    record.outcome = outcome
    record.finished_at = utcnow()
    record.result_summary = summary
    await session.flush()


async def purge_expired(session: AsyncSession, *, now: dt.datetime | None = None) -> dict[str, int]:
    """Delete data past its retention period. Audit log retention is handled by partition rotation."""
    now = now or utcnow()
    policies = {p.data_class: p for p in (await session.execute(select(RetentionPolicy))).scalars()}

    def cutoff(data_class: str) -> dt.datetime | None:
        p = policies.get(data_class)
        if p is None or p.legal_hold:
            return None
        return now - dt.timedelta(days=p.retention_days)

    counts: dict[str, int] = {}

    async def run(name: str, stmt: Any) -> None:
        result = await session.execute(stmt)
        counts[name] = int(cast(CursorResult[Any], result).rowcount or 0)

    counts.update(
        {
            k: 0
            for k in (
                "notifications",
                "alerts_closed",
                "iocs_expired",
                "feed_runs",
                "exposures_closed",
                "reports",
                "event_outbox",
                "regional_items",
                "regional_tombstones",
                "regional_incidents",
                "llm_cache",
                "regional_publications",
                "regional_media_files",
                "regional_media_derived",
                "processing_records",
            )
        }
    )

    if (c := cutoff("notifications")) is not None:
        await run(
            "notifications",
            delete(Notification).where(
                Notification.status.in_(("sent", "failed", "dead")), Notification.created_at < c
            ),
        )
    if (c := cutoff("alerts_closed")) is not None:
        await run(
            "alerts_closed",
            delete(Alert).where(
                Alert.status.in_(("resolved", "false_positive", "suppressed")),
                func.coalesce(Alert.resolved_at, Alert.updated_at) < c,
            ),
        )
    if (c := cutoff("iocs_expired")) is not None:
        await run("iocs_expired", delete(Ioc).where(Ioc.status.in_(("expired", "false_positive")), Ioc.expires_at < c))
    if (c := cutoff("feed_runs")) is not None:
        await run("feed_runs", delete(FeedRun).where(FeedRun.started_at < c))
    if (c := cutoff("exposures_closed")) is not None:
        await run(
            "exposures_closed",
            delete(Exposure).where(
                Exposure.status.in_(("closed", "false_positive")),
                func.coalesce(Exposure.closed_at, Exposure.updated_at) < c,
            ),
        )
    if (c := cutoff("event_outbox")) is not None:
        await run("event_outbox", delete(EventOutbox).where(EventOutbox.status == "done", EventOutbox.processed_at < c))
    if (c := cutoff("regional_items")) is not None:
        # retention_until is set from the policy at insert time; the cutoff also applies a later, shorter policy
        await run(
            "regional_items",
            delete(RegionalItem).where(or_(RegionalItem.retention_until < now, RegionalItem.fetched_at < c)),
        )
    if (c := cutoff("regional_tombstones")) is not None:
        await run("regional_tombstones", delete(RegionalItemTombstone).where(RegionalItemTombstone.seen_at < c))
    if (c := cutoff("regional_incidents")) is not None:
        # items keep their own retention: the FK is ON DELETE SET NULL
        await run(
            "regional_incidents",
            delete(RegionalIncident).where(
                or_(RegionalIncident.retention_until < now, RegionalIncident.last_seen_at < c)
            ),
        )
    if (c := cutoff("llm_cache")) is not None:
        await run("llm_cache", delete(LlmCache).where(or_(LlmCache.expires_at < now, LlmCache.created_at < c)))
    if (c := cutoff("regional_publications")) is not None:
        # the publication log outlives incidents and channels (both FKs are ON DELETE SET NULL)
        await run(
            "regional_publications",
            delete(RegionalPublication).where(RegionalPublication.created_at < c),
        )
    await _purge_media(session, now, policies, cutoff("regional_media_derived"), counts)
    if not getattr(policies.get("reports"), "legal_hold", False):
        report_cutoff = cutoff("reports") or now
        removed = (
            (
                await session.execute(
                    delete(Report)
                    .where(or_(Report.expires_at < now, Report.created_at < report_cutoff))
                    .returning(Report.storage_key)
                )
            )
            .scalars()
            .all()
        )
        counts["reports"] = len(removed)
        _delete_report_files([k for k in removed if k])
    if not getattr(policies.get("processing_records"), "legal_hold", False):
        await run(
            "processing_records",
            delete(ProcessingRecord).where(
                and_(
                    ProcessingRecord.retention_until < now,
                    ~exists().where(FeedRun.processing_record_id == ProcessingRecord.id),
                    ~exists().where(Exposure.detected_by_record_id == ProcessingRecord.id),
                    ~exists().where(RegionalItem.processing_record_id == ProcessingRecord.id),
                )
            ),
        )
    return counts


async def _purge_media(
    session: AsyncSession,
    now: dt.datetime,
    policies: dict[str, RetentionPolicy],
    derived_cutoff: dt.datetime | None,
    counts: dict[str, int],
) -> None:
    """Stage 5 images. Files: due at ``stored_until`` or after the ``regional_media_files`` policy (7 days at most,
    no legal hold); their rows keep the derived fields. Derived rows: older than ``regional_media_derived``, or no
    longer referred to by any item. Files are deleted where the media volume is mounted; the media worker's purge
    (``app.regional.media.purge``) deletes any file that no row refers to any more."""
    configured = getattr(policies.get("regional_media_files"), "retention_days", None) or MEDIA_FILE_MAX_DAYS
    file_cutoff = now - dt.timedelta(days=min(MEDIA_FILE_MAX_DAYS, configured))
    due = (
        await session.execute(
            select(RegionalMedia.sha256, RegionalMedia.stored_path)
            .where(
                RegionalMedia.stored_path.is_not(None),
                RegionalMedia.status != "processing",
                or_(RegionalMedia.stored_until <= now, RegionalMedia.created_at < file_cutoff),
            )
            .with_for_update(skip_locked=True)
        )
    ).all()
    if due:
        queued = RegionalMedia.status == "queued"
        await session.execute(
            update(RegionalMedia)
            .where(RegionalMedia.sha256.in_([sha for sha, _ in due]))
            .values(
                stored_path=None,
                status=case((queued, "failed"), else_=RegionalMedia.status),
                note=case((queued, "file_expired"), else_=RegionalMedia.note),
                updated_at=now,
            )
        )
        _delete_media_files([path for _, path in due if path])
    counts["regional_media_files"] = len(due)
    if derived_cutoff is None:
        return
    orphan = and_(
        RegionalMedia.item_id.is_(None),
        ~exists().where(RegionalMedia.sha256 == any_(RegionalItem.media_sha256)),
    )
    removed = (
        (
            await session.execute(
                delete(RegionalMedia)
                .where(RegionalMedia.status != "processing", or_(RegionalMedia.created_at < derived_cutoff, orphan))
                .returning(RegionalMedia.stored_path)
            )
        )
        .scalars()
        .all()
    )
    counts["regional_media_derived"] = len(removed)
    _delete_media_files([path for path in removed if path])


def _delete_media_files(paths: list[str]) -> None:
    root = Path(get_settings().regional_media_dir).resolve()
    for rel in paths:
        path = (root / rel).resolve()
        if root not in path.parents:
            logger.warning("refusing to delete a media file outside the quarantine directory")
            continue
        try:
            path.unlink(missing_ok=True)
        except OSError:
            logger.warning("could not delete a quarantined media file", exc_info=True)


def _delete_report_files(keys: list[str]) -> None:
    root = Path(get_settings().report_storage_dir).resolve()
    for key in keys:
        path = (root / key).resolve()
        if root not in path.parents:
            logger.warning("refusing to delete report outside storage dir", extra={"key": key})
            continue
        try:
            path.unlink(missing_ok=True)
        except OSError:
            logger.warning("could not delete report file", extra={"key": key}, exc_info=True)
