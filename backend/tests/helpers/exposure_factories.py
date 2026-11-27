"""Module 2 (breach exposure) test helpers: recorded-style HIBP payloads and row factories."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import integrations
from app.models import Asset, Breach, Exposure, Integration, ProcessingRecord
from tests.helpers.factories import make_asset, make_exposure, make_processing_record

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "exposure"
HIBP = "https://haveibeenpwned.com/api/v3"
HIBP_KEY = "0123456789abcdef0123456789abcdef"
DOMAIN = "corp.example.com"


def load_fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text())


def catalog_entry(name: str) -> dict[str, Any]:
    return next(b for b in load_fixture("hibp_breaches.json") if b["Name"] == name)


async def make_integration_secret(
    session: AsyncSession, name: str, secret: str, *, kind: str | None = None, config: dict[str, Any] | None = None
) -> Integration:
    """Insert or update integration ``name`` with an encrypted secret (and optional non-secret config)."""
    integ = await session.scalar(select(Integration).where(Integration.name == name))
    if integ is None:
        integ = Integration(kind=kind or name, name=name)
        session.add(integ)
    integ.enabled = True
    integ.config = config or {}
    await integrations.set_secret(integ, secret)
    await session.flush()
    return integ


async def hibp_key(session: AsyncSession, key: str = HIBP_KEY) -> Integration:
    return await make_integration_secret(session, "hibp", key)


async def monitored_domain(session: AsyncSession, value: str = DOMAIN, **kw: Any) -> Asset:
    """A verified, HIBP-monitored domain asset (the only kind a domain search may target)."""
    kw.setdefault("monitor_hibp", True)
    return await make_asset(session, type="domain", value=value, **kw)


async def hibp_record(session: AsyncSession, asset: Asset, **kw: Any) -> ProcessingRecord:
    """An open (running) ``hibp_domain_search`` processing record for ``asset``."""
    values: dict[str, Any] = {
        "check_type": "hibp_domain_search",
        "subject_type": "asset",
        "subject_ref": str(asset.id),
        "purpose": "Detect compromised credentials of employee accounts",
        "outcome": "running",
    }
    values.update(kw)
    return await make_processing_record(session, **values)


async def seed_catalog(session: AsyncSession, names: list[str] | None = None) -> list[Breach]:
    """Store fixture catalogue entries (all of them by default) through the real upsert."""
    from app.exposure import catalog, hibp

    entries = [e for e in load_fixture("hibp_breaches.json") if names is None or e["Name"] in names]
    records = [r for r in (hibp.parse_breach(e) for e in entries) if r is not None]
    return [await catalog.upsert_breach(session, r) for r in records]


async def exposure_row(
    session: AsyncSession,
    *,
    asset: Asset,
    breach: Breach,
    email: str | None = None,
    status: str = "new",
    severity: str = "high",
    risk_score: int = 75,
    first_detected_at: dt.datetime | None = None,
    **kw: Any,
) -> Exposure:
    """``make_exposure`` with a chosen severity, score and detection time (the foundation factory fixes them)."""
    if status == "accepted_risk":
        kw.setdefault("accepted_until", dt.datetime.now(dt.UTC) + dt.timedelta(days=30))
    exposure = await make_exposure(session, asset=asset, breach=breach, email=email, status=status, **kw)
    exposure.severity, exposure.risk_score = severity, risk_score
    exposure.score_breakdown = {"model": "exposure", "base": 75, "asset_criticality": 3, "asset_factor": 0.9}
    if first_detected_at is not None:
        exposure.first_detected_at = first_detected_at
    await session.flush()
    return exposure
