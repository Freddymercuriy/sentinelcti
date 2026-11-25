"""Factories and fixture loaders for the feeds/vulns workstream (runner, connectors, sink, matching, APIs)."""

from __future__ import annotations

import datetime as dt
import json
import uuid
from decimal import Decimal
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import integrations
from app.models import (
    Asset,
    AssetSoftware,
    FeedRun,
    FeedSource,
    Integration,
    User,
    Vulnerability,
    VulnerabilityMatch,
)
from tests.helpers.factories import make_processing_record, utcnow

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "vulns"


def load_fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text())


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


async def make_user(session: AsyncSession, **kw: Any) -> User:
    values: dict[str, Any] = {
        "issuer": "https://idp.test/realms/sentinel",
        "subject": str(uuid.uuid4()),
        "display_name": "Feed Operator",
        "roles": ["analyst"],
    }
    values.update(kw)
    user = User(**values)
    session.add(user)
    await session.flush()
    return user


async def get_source(session: AsyncSession, key: str) -> FeedSource:
    source = await session.scalar(select(FeedSource).where(FeedSource.key == key))
    assert source is not None, f"feed source {key} is not seeded"
    return source


async def set_integration_secret(
    session: AsyncSession,
    name: str,
    secret: str | None,
    *,
    kind: str | None = None,
    config: dict[str, Any] | None = None,
    enabled: bool = True,
) -> Integration:
    integ = Integration(kind=kind or name, name=name, config=config or {}, enabled=enabled)
    if secret is not None:
        await integrations.set_secret(integ, secret)
    session.add(integ)
    await session.flush()
    return integ


async def make_feed_run(
    session: AsyncSession, key: str, *, status: str = "success", started_at: dt.datetime | None = None, **kw: Any
) -> FeedRun:
    source = await get_source(session, key)
    record = await make_processing_record(session, subject_ref=key)
    started = started_at or utcnow()
    run = FeedRun(
        source_id=source.id,
        processing_record_id=record.id,
        status=status,
        started_at=started,
        finished_at=None if status == "running" else started + dt.timedelta(seconds=5),
        **kw,
    )
    session.add(run)
    await session.flush()
    return run


async def make_vulnerability(session: AsyncSession, cve_id: str | None = None, **kw: Any) -> Vulnerability:
    values: dict[str, Any] = {
        "cve_id": cve_id or f"CVE-2026-{uuid.uuid4().int % 900000 + 100000}",
        "published": utcnow() - dt.timedelta(days=3),
        "last_modified": utcnow() - dt.timedelta(days=1),
        "description": "Example vulnerability allowing remote code execution.",
        "cvss_version": "3.1",
        "cvss_score": Decimal("7.5"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_severity": "high",
    }
    values.update(kw)
    vuln = Vulnerability(**values)
    session.add(vuln)
    await session.flush()
    return vuln


async def make_software(
    session: AsyncSession, asset: Asset, vendor: str, product: str, version: str = "*", cpe23: str | None = None
) -> AssetSoftware:
    software = AssetSoftware(asset_id=asset.id, vendor=vendor, product=product, version=version, cpe23=cpe23)
    session.add(software)
    await session.flush()
    return software


async def make_match(
    session: AsyncSession, vuln: Vulnerability, asset: Asset, *, status: str = "open", **kw: Any
) -> VulnerabilityMatch:
    values: dict[str, Any] = {"match_type": "cpe", "matched_on": "cpe:2.3:a:example:app:*:*:*:*:*:*:*:*"}
    values.update(kw)
    match = VulnerabilityMatch(cve_id=vuln.cve_id, asset_id=asset.id, status=status, **values)
    session.add(match)
    await session.flush()
    return match
