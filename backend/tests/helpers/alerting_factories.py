"""Alerting test helpers: realistic domain-event payloads (docs/API.md "Domain events") and Module 7 rows.

Payload values mirror real upstream data: CISA KEV / NVD entries for CVE-2024-3400 and CVE-2023-4966, the
HIBP ``AlienStealerLogs`` and ``Adobe`` breaches, ThreatFox/URLhaus-style indicators (documentation IP ranges
and ``.example`` domains so no real host is named).
"""

from __future__ import annotations

import datetime as dt
import uuid
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core import events, integrations
from app.models import (
    AlertRule,
    Asset,
    AttackTechnique,
    Breach,
    Exposure,
    FeedSource,
    Integration,
    Notification,
    NotificationChannel,
    Vulnerability,
    VulnerabilityMatch,
)
from app.models.intel import ioc_id
from tests.helpers.factories import make_exposure


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


# --------------------------------------------------------------------------- event payloads


def vuln_payload(**overrides: Any) -> dict[str, Any]:
    """``vuln.created`` for CVE-2024-3400 (PAN-OS GlobalProtect command injection)."""
    payload: dict[str, Any] = {
        "cve_id": "CVE-2024-3400",
        "cvss_score": 10.0,
        "cvss_severity": "CRITICAL",
        "kev": True,
        "kev_ransomware": "Known",
        "cwe_ids": ["CWE-20", "CWE-77"],
        "vendors": ["paloaltonetworks"],
        "products": ["pan-os"],
    }
    payload.update(overrides)
    return payload


def citrix_bleed_payload(**overrides: Any) -> dict[str, Any]:
    """``vuln.created`` for CVE-2023-4966 (Citrix Bleed)."""
    values: dict[str, Any] = {
        "cve_id": "CVE-2023-4966",
        "cvss_score": 9.4,
        "cvss_severity": "CRITICAL",
        "kev": True,
        "kev_ransomware": "Known",
        "cwe_ids": ["CWE-119"],
        "vendors": ["citrix"],
        "products": ["netscaler_application_delivery_controller", "netscaler_gateway"],
    }
    values.update(overrides)
    return vuln_payload(**values)


def kev_added_payload(**overrides: Any) -> dict[str, Any]:
    payload = vuln_payload(
        kev_date_added="2024-04-12",
        kev_due_date="2024-04-19",
        kev_name="Palo Alto Networks PAN-OS Command Injection Vulnerability",
    )
    payload.update(overrides)
    return payload


def vuln_match_payload(asset_id: uuid.UUID | str, **overrides: Any) -> dict[str, Any]:
    payload = vuln_payload(asset_id=str(asset_id), match_type="cpe")
    payload.update(overrides)
    return payload


def ioc_payload(**overrides: Any) -> dict[str, Any]:
    """``ioc.created`` for a ThreatFox-style Cobalt Strike C2 (TEST-NET-3 address)."""
    ioc_type, value = overrides.pop("type", "ipv4"), overrides.pop("value", "203.0.113.45")
    payload: dict[str, Any] = {
        "ioc_id": str(ioc_id(ioc_type, value)),
        "type": ioc_type,
        "value": value,
        "confidence": 75,
        "sources": ["threatfox"],
        "tags": ["cobaltstrike", "c2"],
        "threat_types": ["botnet_cc"],
        "malware_families": ["win.cobalt_strike"],
        "tlp": "clear",
        "attack_techniques": [],
    }
    payload.update(overrides)
    return payload


def url_ioc_payload(**overrides: Any) -> dict[str, Any]:
    """``ioc.created`` for a URLhaus-style Mozi payload URL."""
    values: dict[str, Any] = {
        "type": "url",
        "value": "http://203.0.113.104:42269/i",
        "confidence": 80,
        "sources": ["urlhaus"],
        "tags": ["elf", "mozi"],
        "threat_types": ["malware_download"],
        "malware_families": ["elf.mozi"],
    }
    values.update(overrides)
    return ioc_payload(**values)


def ioc_match_payload(asset_id: uuid.UUID | str, **overrides: Any) -> dict[str, Any]:
    payload = ioc_payload(asset_id=str(asset_id))
    payload.update(overrides)
    return payload


def exposure_payload(
    asset_id: uuid.UUID | str, exposure_id: uuid.UUID | str | None = None, **overrides: Any
) -> dict[str, Any]:
    """``exposure.detected`` for the HIBP ``AlienStealerLogs`` breach (Email addresses, Passwords)."""
    payload: dict[str, Any] = {
        "exposure_id": str(exposure_id or uuid.uuid4()),
        "asset_id": str(asset_id),
        "breach_name": "AlienStealerLogs",
        "data_classes": ["Email addresses", "Passwords"],
        "is_sensitive": False,
        "is_verified": True,
        "is_stealer_log": True,
        "breach_added_days_ago": 3,
        "email_masked": "j***@example.com",
        "risk_score": 77,
        "severity": "high",
    }
    payload.update(overrides)
    return payload


def adobe_exposure_payload(asset_id: uuid.UUID | str, **overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "breach_name": "Adobe",
        "data_classes": ["Email addresses", "Password hints", "Passwords", "Usernames"],
        "is_stealer_log": False,
        "breach_added_days_ago": 4000,
    }
    values.update(overrides)
    return exposure_payload(asset_id, **values)


def feed_failed_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "source_key": "nvd",
        "run_id": str(uuid.uuid4()),
        "consecutive_failures": 3,
        "error": "HTTP 503 from services.nvd.nist.gov after 3 attempts",
    }
    payload.update(overrides)
    return payload


def regional_match_payload(asset_id: uuid.UUID | str, **overrides: Any) -> dict[str, Any]:
    """``regional.asset_match``: a published regional report names an organization asset (synthetic)."""
    payload: dict[str, Any] = {
        "incident_id": "2b2b2b2b-0000-4000-8000-000000000002",
        "item_id": str(uuid.uuid4()),
        "asset_id": str(asset_id),
        "matched": "bank-victim.uz",
        "category": "phishing_fraud",
        "severity": "high",
        "countries": ["UZ"],
        "is_claim": False,
        "confidence": 60,
        "source_key": "uz_news",
    }
    payload.update(overrides)
    return payload


ENTITY_TYPES = {
    "ioc.created": "ioc",
    "ioc.asset_match": "ioc",
    "vuln.created": "vulnerability",
    "vuln.kev_added": "vulnerability",
    "vuln.asset_match": "vulnerability",
    "exposure.detected": "exposure",
    "feed.failed": "feed_source",
    "regional.asset_match": "regional_incident",
}


def _entity_id(event_type: str, payload: dict[str, Any]) -> str:
    for key in ("cve_id", "ioc_id", "exposure_id", "incident_id", "source_key"):
        if key in payload:
            return str(payload[key])
    return event_type


async def emit_event(session: AsyncSession, event_type: str, payload: dict[str, Any]) -> int:
    """Emit like a producer module does (same transaction) and commit; returns the outbox id."""
    event = await events.emit(
        session,
        event_type,
        entity_type=ENTITY_TYPES.get(event_type, "test"),
        entity_id=_entity_id(event_type, payload),
        payload=payload,
    )
    await session.commit()
    return int(event.id)


async def emit_and_dispatch(
    session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession], event_type: str, payload: dict[str, Any]
) -> int:
    event_id = await emit_event(session, event_type, payload)
    await events.dispatch_pending(sessionmaker)
    return event_id


# --------------------------------------------------------------------------- rows


async def make_rule(session: AsyncSession, **kw: Any) -> AlertRule:
    values: dict[str, Any] = {
        "name": f"Test rule {uuid.uuid4().hex[:8]}",
        "event_type": "vuln.asset_match",
        "conditions": {},
        "enabled": True,
    }
    values.update(kw)
    rule = AlertRule(**values)
    session.add(rule)
    await session.flush()
    return rule


async def make_channel(session: AsyncSession, **kw: Any) -> NotificationChannel:
    values: dict[str, Any] = {
        "type": "webhook",
        "name": f"SOC webhook {uuid.uuid4().hex[:6]}",
        "config": {"url": "https://soar.example.com/hooks/sentinel"},
        "min_severity": "low",
    }
    values.update(kw)
    channel = NotificationChannel(**values)
    session.add(channel)
    await session.flush()
    return channel


async def make_notification(
    session: AsyncSession, *, alert_id: uuid.UUID, channel_id: uuid.UUID, **kw: Any
) -> Notification:
    notification = Notification(alert_id=alert_id, channel_id=channel_id, **kw)
    session.add(notification)
    await session.flush()
    return notification


async def make_technique(session: AsyncSession, technique_id: str, name: str, **kw: Any) -> AttackTechnique:
    technique = AttackTechnique(
        id=technique_id,
        name=name,
        is_subtechnique="." in technique_id,
        url=f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
        **kw,
    )
    session.add(technique)
    await session.flush()
    return technique


ATTACK_CATALOGUE = {
    "T1071": "Application Layer Protocol",
    "T1078": "Valid Accounts",
    "T1105": "Ingress Tool Transfer",
    "T1190": "Exploit Public-Facing Application",
    "T1204": "User Execution",
    "T1566": "Phishing",
    "T1589.001": "Credentials",
}


async def seed_attack_catalogue(session: AsyncSession) -> None:
    for technique_id, name in ATTACK_CATALOGUE.items():
        await make_technique(session, technique_id, name)


async def make_feed_source(session: AsyncSession, key: str = "nvd", **kw: Any) -> FeedSource:
    """Insert or update the ``feed_sources`` row for ``key``.

    An upsert because feat/vulns seeds one row per feed key (``key`` is UNIQUE); tests stay valid after the
    merge as long as they set every column they depend on.
    """
    values: dict[str, Any] = {"name": key.upper(), "interval_seconds": 3600}
    values.update(kw)
    source = await session.scalar(select(FeedSource).where(FeedSource.key == key))
    if source is None:
        source = FeedSource(key=key, **values)
        session.add(source)
    else:
        for column, value in values.items():
            setattr(source, column, value)
    await session.flush()
    return source


async def make_integration(
    session: AsyncSession,
    name: str,
    *,
    kind: str | None = None,
    has_secret: bool = True,
    enabled: bool = True,
) -> Integration:
    """Insert or update the ``integrations`` row ``name``, with an encrypted dummy secret unless ``has_secret`` is off."""
    integ = await session.scalar(select(Integration).where(Integration.name == name))
    if integ is None:
        integ = Integration(kind=kind or name, name=name)
        session.add(integ)
    integ.enabled = enabled
    if has_secret:
        await integrations.set_secret(integ, f"dummy-{name}-key-{uuid.uuid4().hex[:8]}")
    else:
        integrations.clear_secret(integ)
    await session.flush()
    return integ


async def make_exposure_row(
    session: AsyncSession,
    *,
    asset: Asset,
    breach: Breach,
    severity: str = "high",
    status: str = "new",
    first_detected_at: dt.datetime | None = None,
    **kw: Any,
) -> Exposure:
    """``make_exposure`` with a chosen severity and detection time (the foundation factory fixes severity)."""
    exposure = await make_exposure(session, asset=asset, breach=breach, status=status, **kw)
    exposure.severity = severity
    if first_detected_at is not None:
        exposure.first_detected_at = first_detected_at
    await session.flush()
    return exposure


async def make_vulnerability(session: AsyncSession, cve_id: str = "CVE-2024-3400", **kw: Any) -> Vulnerability:
    values: dict[str, Any] = {
        "cve_id": cve_id,
        "cvss_score": Decimal("10.0"),
        "cvss_severity": "CRITICAL",
        "cvss_version": "3.1",
        "kev": False,
    }
    values.update(kw)
    vuln = Vulnerability(**values)
    session.add(vuln)
    await session.flush()
    return vuln


async def make_vuln_match(session: AsyncSession, *, cve_id: str, asset_id: uuid.UUID, **kw: Any) -> VulnerabilityMatch:
    values: dict[str, Any] = {"cve_id": cve_id, "asset_id": asset_id, "match_type": "cpe", "status": "open"}
    values.update(kw)
    match = VulnerabilityMatch(**values)
    session.add(match)
    await session.flush()
    return match
