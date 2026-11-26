"""Test factories for the intel module (feed sources/runs, sink contexts, observations, allowlist, sightings).

``make_feed_source`` is get-or-create so tests keep working once ``feat/vulns`` seeds the feed_sources rows.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.http import outbound_client
from app.feeds.base import Batch, FeedContext, IndicatorObservation, SinkContext
from app.models import AllowlistEntry, FeedRun, FeedSource, Ioc, IocSighting
from app.models.intel import ioc_id, value_hash
from tests.helpers.factories import make_processing_record

FEED_NAMES = {
    "urlhaus": "abuse.ch URLhaus",
    "malwarebazaar": "abuse.ch MalwareBazaar",
    "threatfox": "abuse.ch ThreatFox",
    "otx": "AlienVault OTX",
    "misp": "MISP",
    "nvd": "NVD",
    "cisa_kev": "CISA KEV",
}


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


async def make_feed_source(
    session: AsyncSession,
    key: str = "urlhaus",
    *,
    reliability: str = "B",
    default_confidence: int = 80,
    default_tlp: str = "clear",
    **kw: Any,
) -> FeedSource:
    source = await session.scalar(select(FeedSource).where(FeedSource.key == key))
    if source is None:
        source = FeedSource(key=key, name=FEED_NAMES.get(key, key))
        session.add(source)
    source.reliability = reliability
    source.default_confidence = default_confidence
    source.default_tlp = default_tlp
    for name, value in kw.items():
        setattr(source, name, value)
    await session.flush()
    return source


async def make_feed_run(session: AsyncSession, source: FeedSource) -> FeedRun:
    record = await make_processing_record(session, subject_ref=source.key)
    run = FeedRun(source_id=source.id, processing_record_id=record.id)
    session.add(run)
    await session.flush()
    return run


async def make_sink_context(
    session: AsyncSession, key: str = "urlhaus", *, now: dt.datetime | None = None, **source_kw: Any
) -> SinkContext:
    source = await make_feed_source(session, key, **source_kw)
    run = await make_feed_run(session, source)
    return SinkContext(session=session, source=source, run=run, now=now or utcnow())


def obs(ioc_type: str, value: str, **kw: Any) -> IndicatorObservation:
    return IndicatorObservation(type=ioc_type, value=value, **kw)  # type: ignore[arg-type]


async def make_allowlist_entry(
    session: AsyncSession,
    entry_type: str,
    value: str,
    *,
    reason: str = "known benign infrastructure",
    expires_at: dt.datetime | None = None,
) -> AllowlistEntry:
    entry = AllowlistEntry(type=entry_type, value=value, reason=reason, expires_at=expires_at)
    session.add(entry)
    await session.flush()
    return entry


async def make_intel_ioc(
    session: AsyncSession,
    ioc_type: str = "domain",
    value: str | None = None,
    *,
    status: str = "active",
    confidence: int = 70,
    last_seen: dt.datetime | None = None,
    sources: tuple[FeedSource, ...] = (),
    **kw: Any,
) -> Ioc:
    """An IOC row plus one sighting per given source (as the sink would leave it)."""
    value = value or f"{uuid.uuid4().hex[:10]}.bad.example"
    last_seen = last_seen or utcnow()
    values: dict[str, Any] = {
        "first_seen": last_seen,
        "expires_at": last_seen + dt.timedelta(days=30),
        "ttl_seconds": 30 * 86400,
        "tlp": "clear",
        "tags": [],
        "threat_types": [],
        "malware_families": [],
        "attack_techniques": [],
        "source_count": max(1, len(sources)),
    }
    values.update(kw)
    ioc = Ioc(
        id=ioc_id(ioc_type, value),
        type=ioc_type,
        value=value,
        value_sha256=value_hash(value),
        status=status,
        confidence=confidence,
        base_confidence=confidence,
        last_seen=last_seen,
        **values,
    )
    session.add(ioc)
    await session.flush()
    for source in sources:
        session.add(
            IocSighting(
                ioc_id=ioc.id,
                source_id=source.id,
                source_ref=f"ref-{source.key}",
                first_seen=values["first_seen"],
                last_seen=last_seen,
                times_seen=1,
                source_confidence=confidence,
                context={},
            )
        )
    await session.flush()
    return ioc


# --------------------------------------------------------------------------- connectors

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "intel"
FIXED_NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.UTC)
API_KEY = "test-key-0123456789abcdef"


def load_fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text())


def make_feed_context(
    key: str,
    client: Any,
    *,
    api_key: str | None = API_KEY,
    cursor: dict[str, Any] | None = None,
    config: dict[str, Any] | None = None,
    now: dt.datetime = FIXED_NOW,
) -> FeedContext:
    return FeedContext(
        source_key=key,
        cursor=cursor or {},
        api_key=api_key,
        config=config or {},
        client=client,
        now=now,
        default_confidence=50,
    )


async def collect(connector: Any, key: str, **kw: Any) -> list[Batch]:
    """Run a connector against a real outbound client (mock the HTTP layer with respx)."""
    async with outbound_client() as client:
        ctx = make_feed_context(key, client, **kw)
        return [batch async for batch in connector.fetch(ctx)]


def observations(batches: list[Batch]) -> list[Any]:
    return [o for b in batches for o in b.indicators]


# --------------------------------------------------------------------------- OpenSearch

OS_URL = "http://opensearch.test:9200"


def os_fixture(name: str) -> Any:
    return load_fixture("opensearch_responses.json")[name]


def bulk_actions(request: Any) -> list[tuple[str, dict[str, Any], dict[str, Any] | None]]:
    """Parse an NDJSON ``_bulk`` body into ``(action, metadata, source)`` triples."""
    lines = [json.loads(line) for line in request.content.decode().splitlines() if line.strip()]
    out: list[tuple[str, dict[str, Any], dict[str, Any] | None]] = []
    i = 0
    while i < len(lines):
        ((action, meta),) = lines[i].items()
        if action == "delete":
            out.append((action, meta, None))
            i += 1
        else:
            out.append((action, meta, lines[i + 1]))
            i += 2
    return out


def opensearch_bulk_responder(*templates: str) -> Any:
    """respx side effect answering ``_bulk`` like OpenSearch; one item template per call (last one repeats)."""
    calls: list[str] = list(templates) or ["bulk_item_ok"]

    def respond(request: httpx.Request) -> httpx.Response:
        template = calls.pop(0) if len(calls) > 1 else calls[0]
        items = []
        for action, meta, _source in bulk_actions(request):
            name = "bulk_item_delete_not_found" if action == "delete" and template == "bulk_item_ok" else template
            item = {**os_fixture(name), "_id": meta["_id"], "_index": meta.get("_index", "sentinel-iocs-v1")}
            items.append({action: item})
        errors = any("error" in next(iter(i.values())) for i in items)
        return httpx.Response(200, json={"took": 3, "errors": errors, "items": items})

    return respond
