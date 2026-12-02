"""Factories for Module 8 (Central Asia threat feed): regional feed sources, profiles, items and sink contexts."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.privacy import SYSTEM_PURPOSES
from app.feeds.base import ReportObservation, SinkContext
from app.models import FeedRun, FeedSource, User
from tests.helpers.factories import make_processing_record

REGIONAL_PURPOSE = SYSTEM_PURPOSES["regional_watch"]


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


async def make_regional_source(
    session: AsyncSession,
    key: str = "example_rss",
    *,
    connector: str = "rss",
    enabled: bool = True,
    config: dict[str, Any] | None = None,
    **kw: Any,
) -> FeedSource:
    """A ``module='regional'`` feed source (no profile; see ``make_profile``)."""
    values: dict[str, Any] = {
        "key": key,
        "name": f"Example source {key}",
        "connector": connector,
        "module": "regional",
        "enabled": enabled,
        "config": config if config is not None else {"url": f"https://{key.replace('_', '-')}.example/feed/"},
        "reliability": "C",
        "interval_seconds": 3600,
        "purpose": REGIONAL_PURPOSE,
        "lia_ref": "LIA-SENTINEL-001",
    }
    values.update(kw)
    source = FeedSource(**values)
    session.add(source)
    await session.flush()
    return source


async def make_admin_user(session: AsyncSession, **kw: Any) -> User:
    values: dict[str, Any] = {
        "issuer": "https://idp.test/realms/sentinel",
        "subject": str(uuid.uuid4()),
        "display_name": "Registry Admin",
        "roles": ["admin"],
    }
    values.update(kw)
    user = User(**values)
    session.add(user)
    await session.flush()
    return user


async def make_regional_run(session: AsyncSession, source: FeedSource) -> FeedRun:
    record = await make_processing_record(
        session, check_type="regional_watch", subject_ref=source.key, purpose=REGIONAL_PURPOSE
    )
    run = FeedRun(source_id=source.id, processing_record_id=record.id)
    session.add(run)
    await session.flush()
    return run


async def make_report_context(
    session: AsyncSession, key: str = "example_rss", *, now: dt.datetime | None = None, **source_kw: Any
) -> SinkContext:
    source = await session.scalar(select(FeedSource).where(FeedSource.key == key))
    if source is None:
        source = await make_regional_source(session, key, **source_kw)
    run = await make_regional_run(session, source)
    return SinkContext(session=session, source=source, run=run, now=now or utcnow())


def report(
    *,
    external_id: str | None = "guid-1",
    url: str | None = "https://news.example/2026/12/item-1",
    title: str = "Sample advisory",
    text: str = "A short sample advisory about a phishing wave.",
    published_at: dt.datetime | None = None,
    language: str | None = None,
    **kw: Any,
) -> ReportObservation:
    return ReportObservation(
        external_id=external_id,
        url=url,
        title=title,
        text=text,
        published_at=published_at,
        language=language,
        **kw,
    )


def sha(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode()).hexdigest()


async def make_item(session: AsyncSession, source: FeedSource | None = None, **kw: Any) -> Any:
    """A stored (already masked) regional item."""
    from app.models import RegionalItem

    if source is None:
        source = await session.scalar(select(FeedSource).where(FeedSource.key == "example_rss"))
        if source is None:
            source = await make_regional_source(session)
    record_id = kw.pop("processing_record_id", None)
    if record_id is None:
        record = await make_processing_record(
            session, check_type="regional_watch", subject_ref=source.key, purpose=REGIONAL_PURPOSE
        )
        record_id = record.id
    marker = uuid.uuid4().hex
    values: dict[str, Any] = {
        "source_id": source.id,
        "external_id": f"ext-{marker[:8]}",
        "canonical_url": f"https://news.example/{marker[:8]}",
        "url_sha256": sha(f"https://news.example/{marker[:8]}"),
        "title": "Masked title",
        "snippet": "Masked snippet",
        "content_sha256": sha(marker),
        "processing_record_id": record_id,
        "fetched_at": utcnow(),
        "retention_until": utcnow() + dt.timedelta(days=180),
    }
    values.update(kw)
    item = RegionalItem(**values)
    session.add(item)
    await session.flush()
    return item


async def make_profile(session: AsyncSession, source: FeedSource, **kw: Any) -> Any:
    """The registry profile of a regional source (an admin approver is created when none is given)."""
    from app.models import RegionalSourceProfile

    approver = kw.pop("approved_by", None)
    if approver is None:
        approver = (await make_admin_user(session)).id
    values: dict[str, Any] = {
        "source_id": source.id,
        "source_type": "news",
        "country_focus": [],
        "publication_policy": "review",
        "legal_ref": "LIA-REG-2026-01",
        "approved_by": approver,
        "approved_at": utcnow(),
        "source_family": source.key,
    }
    values.update(kw)
    profile = RegionalSourceProfile(**values)
    session.add(profile)
    await session.flush()
    return profile
