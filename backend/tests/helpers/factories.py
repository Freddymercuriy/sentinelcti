"""Test data factories for foundation tables. Module-specific factories belong in their own helper files."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core import crypto
from app.models import Alert, Asset, Breach, Exposure, Ioc, ProcessingRecord, Report
from app.models.intel import ioc_id, value_hash

NOW = dt.datetime.now(dt.UTC)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


async def make_asset(
    session: AsyncSession,
    *,
    type: str = "domain",
    value: str | None = None,
    criticality: int = 3,
    verified: bool = True,
    **kw: Any,
) -> Asset:
    asset = Asset(
        type=type,
        value=value or f"{uuid.uuid4().hex[:8]}.example.com",
        criticality=criticality,
        verified_at=utcnow() if verified else None,
        verification_method="manual_approval" if verified else None,
        **kw,
    )
    session.add(asset)
    await session.flush()
    return asset


async def make_ioc(
    session: AsyncSession,
    *,
    type: str = "domain",
    value: str | None = None,
    status: str = "active",
    confidence: int = 70,
    last_seen: dt.datetime | None = None,
    expires_at: dt.datetime | None = None,
    **kw: Any,
) -> Ioc:
    value = value or f"{uuid.uuid4().hex[:10]}.bad.example"
    last_seen = last_seen or utcnow()
    ioc = Ioc(
        id=ioc_id(type, value),
        type=type,
        value=value,
        value_sha256=value_hash(value),
        status=status,
        confidence=confidence,
        base_confidence=confidence,
        first_seen=last_seen,
        last_seen=last_seen,
        expires_at=expires_at or last_seen + dt.timedelta(days=30),
        ttl_seconds=30 * 86400,
        **kw,
    )
    session.add(ioc)
    await session.flush()
    return ioc


async def make_processing_record(session: AsyncSession, **kw: Any) -> ProcessingRecord:
    values: dict[str, Any] = {
        "check_type": "feed_ingest",
        "subject_type": "feed_source",
        "subject_ref": "test",
        "lawful_basis": "legitimate_interests",
        "purpose": "Threat intelligence for network security",
        "lia_ref": "LIA-TEST",
        "performed_by_system": "pytest",
        "retention_until": utcnow() + dt.timedelta(days=365),
    }
    values.update(kw)
    rec = ProcessingRecord(**values)
    session.add(rec)
    await session.flush()
    return rec


async def make_alert(
    session: AsyncSession,
    *,
    status: str = "new",
    severity: str = "high",
    risk_score: int = 75,
    **kw: Any,
) -> Alert:
    values: dict[str, Any] = {
        "event_type": "vuln.kev_added",
        "title": "Test alert",
        "severity": severity,
        "risk_score": risk_score,
        "fingerprint": uuid.uuid4().hex,
        "status": status,
        "entity_type": "vulnerability",
        "entity_id": "CVE-2024-3400",
    }
    values.update(kw)
    alert = Alert(**values)
    session.add(alert)
    await session.flush()
    return alert


async def make_breach(session: AsyncSession, name: str | None = None, **kw: Any) -> Breach:
    values: dict[str, Any] = {
        "name": name or f"Breach{uuid.uuid4().hex[:6]}",
        "title": "Example Breach",
        "domain": "breached.example",
        "breach_date": dt.date(2024, 1, 1),
        "added_date": utcnow() - dt.timedelta(days=10),
        "pwn_count": 1000,
        "data_classes": ["Email addresses", "Passwords"],
    }
    values.update(kw)
    breach = Breach(**values)
    session.add(breach)
    await session.flush()
    return breach


async def make_exposure(
    session: AsyncSession,
    *,
    asset: Asset,
    breach: Breach,
    email: str | None = None,
    status: str = "new",
    record: ProcessingRecord | None = None,
    **kw: Any,
) -> Exposure:
    email = email or f"user{uuid.uuid4().hex[:6]}@{asset.value}"
    record = record or await make_processing_record(
        session, check_type="hibp_domain_search", subject_type="asset", subject_ref=str(asset.id)
    )
    exposure = Exposure(
        asset_id=asset.id,
        breach_name=breach.name,
        email_hmac=crypto.get_blind_index().compute(email, domain="email"),
        email_ciphertext=await crypto.encrypt_pii(email, context="exposure.email"),
        email_masked=crypto.mask_email(email),
        sensitive=breach.is_sensitive,
        severity="high",
        risk_score=75,
        status=status,
        detected_by_record_id=record.id,
        **kw,
    )
    session.add(exposure)
    await session.flush()
    return exposure


async def make_report(session: AsyncSession, **kw: Any) -> Report:
    values: dict[str, Any] = {
        "report_type": "alert_digest",
        "format": "csv",
        "status": "done",
        "expires_at": utcnow() + dt.timedelta(days=90),
    }
    values.update(kw)
    report = Report(**values)
    session.add(report)
    await session.flush()
    return report
