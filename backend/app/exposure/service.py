"""Breach exposure ingest: HIBP domain search for the organization's own verified, monitored domains.

GUARDRAIL (ARCHITECTURE.md §1): HIBP is only ever queried for an ``assets`` row with ``type = 'domain'``,
``verified_at`` set and ``monitor_hibp`` on (the DB also enforces that ``monitor_hibp`` implies a verified domain).
Nothing else (no free-text domain, no individual email address) reaches HIBP from this module.

Flow of ``check_domain`` (one processing record per check, opened by the caller with the lawful basis):

1. guard the asset, read the ``hibp`` integration key (missing -> record failed ``missing_key``);
2. ``GET /breacheddomain/{domain}`` -> ``{alias: [breach names]}``; breach names missing from the local catalogue
   are fetched with ``GET /breach/{name}`` and upserted first;
3. ``email = alias@domain`` (lowercase). Fabricated and spam-list breaches are skipped. Known
   ``(email_hmac, breach_name)`` pairs are unchanged; new pairs become ``exposures`` rows (AES-GCM email, blind
   index, masked form, ``app.core.risk.score_exposure``) and emit ``exposure.detected`` with the masked email only;
4. the record is closed with counts only, the transaction committed, then ``exposure.detected`` is pushed to the
   realtime channel (best effort).

Emails never appear in logs, errors, processing records or events.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import ColumnElement, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import crypto, events, integrations, privacy, risk
from app.exposure import catalog, hibp
from app.models import Asset, Breach, Exposure, ProcessingRecord, utcnow

logger = logging.getLogger(__name__)

CHECK_TYPE = "hibp_domain_search"
INTEGRATION = "hibp"
EMAIL_CONTEXT = "exposure.email"
DETECTED = "exposure.detected"
ALIAS_RE = re.compile(r"^[^\s@]{1,64}$")
MAX_BREACH_LOOKUPS = 50


class CheckError(Exception):
    """A domain check was refused or failed; ``code`` is the short code stored on the processing record."""

    code = "check_failed"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class NotMonitorable(CheckError):
    """The asset is not a verified domain with ``monitor_hibp`` enabled (API: 422; scheduled runs: skipped)."""

    code = "not_monitorable"


class MissingKey(CheckError):
    """The ``hibp`` integration has no usable API key."""

    code = "missing_key"


class CheckFailed(CheckError):
    """HIBP rejected or failed the domain search; ``code`` comes from the typed HIBP error."""


@dataclass(frozen=True)
class CheckResult:
    outcome: Literal["success", "partial"]
    summary: dict[str, int]
    exposure_ids: tuple[uuid.UUID, ...]

    @property
    def new_exposures(self) -> int:
        return len(self.exposure_ids)


def monitorable_conditions() -> tuple[ColumnElement[bool], ...]:
    """SQL form of the guardrail: verified domain assets with HIBP monitoring enabled."""
    return (Asset.type == "domain", Asset.verified_at.is_not(None), Asset.monitor_hibp.is_(True))


def is_monitorable(asset: Asset | None) -> bool:
    return asset is not None and asset.type == "domain" and asset.verified_at is not None and asset.monitor_hibp


async def _fail(session: AsyncSession, record: ProcessingRecord, code: str) -> None:
    await privacy.close_record(session, record, outcome="failed", result_summary={"error": code})
    await session.commit()


async def _resolve_breaches(session: AsyncSession, client: hibp.HibpClient, names: set[str]) -> dict[str, Breach]:
    """Local catalogue rows for ``names``; unknown names are looked up on HIBP (keyless) and upserted."""
    if not names:
        return {}
    known = {b.name: b for b in (await session.scalars(select(Breach).where(Breach.name.in_(names)))).all()}
    unknown = sorted(name for name in names - known.keys() if hibp.BREACH_NAME_RE.fullmatch(name))
    for name in unknown[:MAX_BREACH_LOOKUPS]:
        try:
            found = await client.breach(name)
        except hibp.HibpError as exc:
            logger.warning("hibp breach lookup failed", extra={"code": exc.code, "status_code": exc.status_code})
            continue
        if found is not None:
            known[name] = await catalog.upsert_breach(session, found)
    return known


def _detected_payload(
    exposure_id: uuid.UUID, asset: Asset, breach: Breach, scored: risk.RiskResult, masked: str
) -> dict[str, Any]:
    added_days = (utcnow() - breach.added_date).days if breach.added_date else None
    return {
        "exposure_id": exposure_id,
        "asset_id": asset.id,
        "breach_name": breach.name,
        "data_classes": list(breach.data_classes),
        "is_sensitive": breach.is_sensitive,
        "is_verified": breach.is_verified,
        "is_stealer_log": breach.is_stealer_log,
        "breach_added_days_ago": added_days,
        "email_masked": masked,
        "risk_score": scored.score,
        "severity": scored.severity,
    }


async def _store(
    session: AsyncSession,
    asset: Asset,
    record: ProcessingRecord,
    aliases: Mapping[str, list[str]],
    breaches: Mapping[str, Breach],
    counts: Counter[str],
) -> list[tuple[uuid.UUID, str]]:
    index = crypto.get_blind_index()
    domain = asset.value.lower()
    candidates: dict[tuple[bytes, str], tuple[str, Breach]] = {}
    for alias, names in aliases.items():
        local = alias.strip().lower()
        if not ALIAS_RE.fullmatch(local):
            counts["invalid_aliases"] += 1
            continue
        email = f"{local}@{domain}"
        digest = index.compute(email, domain="email")
        for name in names:
            breach = breaches.get(name)
            if breach is None:
                counts["unresolved"] += 1
            elif breach.is_fabricated or breach.is_spam_list:
                counts["skipped"] += 1
            else:
                candidates.setdefault((digest, breach.name), (email, breach))

    existing: set[tuple[bytes, str]] = set()
    if candidates:
        rows = await session.execute(
            select(Exposure.email_hmac, Exposure.breach_name).where(
                Exposure.email_hmac.in_({digest for digest, _ in candidates})
            )
        )
        existing = {(bytes(digest), name) for digest, name in rows}

    created: list[tuple[uuid.UUID, str]] = []
    now = utcnow()
    for (digest, name), (email, breach) in candidates.items():
        if (digest, name) in existing:
            counts["unchanged"] += 1
            continue
        scored = risk.score_exposure(
            data_classes=breach.data_classes, is_stealer_log=breach.is_stealer_log, criticality=asset.criticality
        )
        masked = crypto.mask_email(email)
        stmt = (
            pg_insert(Exposure)
            .values(
                asset_id=asset.id,
                breach_name=breach.name,
                email_hmac=digest,
                email_ciphertext=await crypto.encrypt_pii(email, context=EMAIL_CONTEXT),
                email_masked=masked,
                sensitive=breach.is_sensitive,
                severity=scored.severity,
                risk_score=scored.score,
                score_breakdown=scored.breakdown,
                status="new",
                detected_by_record_id=record.id,
                first_detected_at=now,
            )
            .on_conflict_do_nothing(index_elements=["email_hmac", "breach_name"])
            .returning(Exposure.id)
        )
        exposure_id = await session.scalar(stmt)
        if exposure_id is None:  # a concurrent check stored the same pair first
            counts["unchanged"] += 1
            continue
        await events.emit(
            session,
            DETECTED,
            entity_type="exposure",
            entity_id=exposure_id,
            payload=_detected_payload(exposure_id, asset, breach, scored, masked),
        )
        created.append((exposure_id, scored.severity))
    return created


async def check_domain(session: AsyncSession, asset_id: uuid.UUID, record: ProcessingRecord) -> CheckResult:
    """Run one HIBP domain search under ``record``; commits. Typed errors close the record ``failed`` first."""
    if (record.check_type, record.subject_type, record.subject_ref) != (CHECK_TYPE, "asset", str(asset_id)):
        raise ValueError("the processing record does not cover a domain search of this asset")
    asset = await session.get(Asset, asset_id)
    if asset is None or not is_monitorable(asset):
        await _fail(session, record, NotMonitorable.code)
        raise NotMonitorable("HIBP checks are limited to verified domain assets with HIBP monitoring enabled")
    key = await integrations.get_secret(session, INTEGRATION)
    if not key:
        await _fail(session, record, MissingKey.code)
        raise MissingKey("The hibp integration has no API key")

    async with hibp.open_client(key) as client:
        try:
            aliases = await client.breached_domain(asset.value)
        except hibp.HibpError as exc:
            await _fail(session, record, exc.code)
            raise CheckFailed(f"HIBP domain search failed ({exc.code})", code=exc.code) from None
        names = {name for breach_names in aliases.values() for name in breach_names}
        breaches = await _resolve_breaches(session, client, names)

    counts: Counter[str] = Counter()
    created = await _store(session, asset, record, aliases, breaches, counts)
    summary = {
        "aliases_seen": len(aliases),
        "breaches_seen": len(names),
        "new_exposures": len(created),
        "unchanged": counts["unchanged"],
        "skipped": counts["skipped"],
        "unresolved": counts["unresolved"],
        "invalid_aliases": counts["invalid_aliases"],
    }
    outcome: Literal["success", "partial"] = "partial" if summary["unresolved"] else "success"
    await privacy.close_record(session, record, outcome=outcome, result_summary=summary)
    await session.commit()
    for exposure_id, severity in created:
        await events.publish_realtime(DETECTED, {"id": str(exposure_id), "severity": severity})
    logger.info("hibp domain search finished", extra={"asset_id": str(asset_id), "outcome": outcome, **summary})
    return CheckResult(outcome=outcome, summary=summary, exposure_ids=tuple(i for i, _ in created))


async def _close_crashed(session: AsyncSession, record_id: uuid.UUID) -> None:
    """After an unexpected error: drop the partial work, keep the lawful-basis record closed ``internal_error``."""
    await session.rollback()
    record = await session.get(ProcessingRecord, record_id, populate_existing=True)
    if record is not None and record.outcome == "running":
        await _fail(session, record, "internal_error")


async def run_check(session: AsyncSession, asset_id: uuid.UUID, record_id: uuid.UUID) -> CheckResult | None:
    """Task entry point: ``check_domain`` under an existing record, idempotent under redelivery.

    Returns ``None`` when the record is gone or already closed, or when the check was refused/failed (the
    record then carries the error code). Unexpected errors close the record ``internal_error`` and re-raise.
    """
    record = await session.get(ProcessingRecord, record_id)
    if record is None or record.outcome != "running":
        logger.info("hibp check skipped: record missing or already closed", extra={"record_id": str(record_id)})
        return None
    try:
        return await check_domain(session, asset_id, record)
    except CheckError as exc:
        logger.warning("hibp check did not complete", extra={"asset_id": str(asset_id), "code": exc.code})
        return None
    except Exception:
        await _close_crashed(session, record_id)
        raise


async def check_all_domains(session: AsyncSession) -> dict[str, int]:
    """Scheduled sweep: one system-basis processing record and one domain search per monitored domain."""
    asset_ids = list(
        (await session.scalars(select(Asset.id).where(*monitorable_conditions()).order_by(Asset.value))).all()
    )
    totals = {"domains": len(asset_ids), "succeeded": 0, "failed": 0, "skipped": 0, "new_exposures": 0}
    basis = privacy.system_basis(CHECK_TYPE)
    for asset_id in asset_ids:
        record = await privacy.open_record(
            session,
            check_type=CHECK_TYPE,
            subject_type="asset",
            subject_ref=str(asset_id),
            basis=basis,
            performed_by_system="scheduler",
        )
        await session.commit()
        try:
            result = await check_domain(session, asset_id, record)
        except NotMonitorable:
            totals["skipped"] += 1
            continue
        except CheckError:
            totals["failed"] += 1
            continue
        except Exception:
            logger.exception("hibp check crashed", extra={"asset_id": str(asset_id)})
            await _close_crashed(session, record.id)
            totals["failed"] += 1
            continue
        totals["succeeded"] += 1
        totals["new_exposures"] += result.new_exposures
    return totals
