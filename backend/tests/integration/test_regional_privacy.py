"""Module 8 retention and lawful-basis plumbing: data classes, purge branches, purposes."""

import datetime as dt

from sqlalchemy import select, update

from app.core import privacy
from app.models import (
    LlmCache,
    ProcessingRecord,
    RegionalIncident,
    RegionalItem,
    RegionalItemTombstone,
    RetentionPolicy,
    utcnow,
)
from app.models.foundation import CHECK_TYPES, DATA_CLASSES
from tests.helpers.factories import make_processing_record
from tests.helpers.regional_factories import make_item, make_regional_source, sha


def test_check_types_and_purposes_cover_module_8():
    for check_type in ("regional_watch", "darkweb_watch", "media_analysis"):
        assert check_type in CHECK_TYPES
        assert len(privacy.SYSTEM_PURPOSES[check_type]) >= 10
    assert privacy.SYSTEM_PURPOSES["regional_watch"] == (
        "Network and information security: regional threat intelligence from published sources"
    )
    basis = privacy.system_basis("regional_watch")
    assert (basis.lawful_basis, basis.lia_ref) == ("legitimate_interests", "LIA-SENTINEL-001")
    assert {"regional_items", "regional_tombstones", "regional_incidents", "llm_cache"} <= set(DATA_CLASSES)


async def test_retention_defaults_are_seeded(session):
    rows = {p.data_class: p.retention_days for p in (await session.execute(select(RetentionPolicy))).scalars()}
    assert (rows["regional_items"], rows["regional_tombstones"]) == (180, 14)
    assert (rows["regional_incidents"], rows["llm_cache"]) == (365, 30)


async def test_purge_removes_expired_items_and_old_tombstones_only(session):
    now = utcnow()
    source = await make_regional_source(session, "old_news")
    expired = await make_item(session, source, retention_until=now - dt.timedelta(days=1))
    aged = await make_item(
        session, source, fetched_at=now - dt.timedelta(days=200), retention_until=now + dt.timedelta(days=5)
    )
    kept = await make_item(session, source)
    session.add_all(
        [
            RegionalItemTombstone(source_id=source.id, content_sha256=sha("a"), seen_at=now - dt.timedelta(days=15)),
            RegionalItemTombstone(source_id=source.id, content_sha256=sha("b"), seen_at=now - dt.timedelta(days=1)),
        ]
    )
    await session.commit()

    counts = await privacy.purge_expired(session, now=now)
    await session.commit()

    assert counts["regional_items"] == 2 and counts["regional_tombstones"] == 1
    remaining = set((await session.execute(select(RegionalItem.id))).scalars())
    assert remaining == {kept.id}
    assert expired.id not in remaining and aged.id not in remaining
    seen = list((await session.execute(select(RegionalItemTombstone.content_sha256))).scalars())
    assert seen == [sha("b")]


async def test_legal_hold_keeps_items_and_their_records(session):
    now = utcnow()
    record = await make_processing_record(
        session, check_type="regional_watch", retention_until=now - dt.timedelta(days=1)
    )
    item = await make_item(session, processing_record_id=record.id, retention_until=now - dt.timedelta(days=1))
    await session.execute(
        update(RetentionPolicy).where(RetentionPolicy.data_class == "regional_items").values(legal_hold=True)
    )
    await session.commit()

    counts = await privacy.purge_expired(session, now=now)
    await session.commit()

    assert counts["regional_items"] == 0
    assert await session.get(RegionalItem, item.id) is not None
    assert await session.get(ProcessingRecord, record.id) is not None  # still referenced by the item


async def test_purge_removes_expired_incidents_and_llm_cache_entries(session):
    now = utcnow()
    expired = RegionalIncident(title="Expired", retention_until=now - dt.timedelta(days=1), last_seen_at=now)
    stale = RegionalIncident(
        title="Stale", retention_until=now + dt.timedelta(days=30), last_seen_at=now - dt.timedelta(days=400)
    )
    kept = RegionalIncident(title="Kept", retention_until=now + dt.timedelta(days=300), last_seen_at=now)
    session.add_all([expired, stale, kept])
    session.add_all(
        [
            LlmCache(key=sha("expired"), result={}, created_at=now, expires_at=now - dt.timedelta(seconds=1)),
            LlmCache(
                key=sha("old"), result={}, created_at=now - dt.timedelta(days=31), expires_at=now + dt.timedelta(days=1)
            ),
            LlmCache(key=sha("fresh"), result={}, created_at=now, expires_at=now + dt.timedelta(days=30)),
        ]
    )
    await session.commit()

    counts = await privacy.purge_expired(session, now=now)
    await session.commit()

    assert counts["regional_incidents"] == 2 and counts["llm_cache"] == 2
    assert list((await session.execute(select(RegionalIncident.title))).scalars()) == ["Kept"]
    assert list((await session.execute(select(LlmCache.key))).scalars()) == [sha("fresh")]


async def test_purging_an_incident_keeps_its_items_unlinked(session):
    now = utcnow()
    source = await make_regional_source(session, "linked_news")
    incident = RegionalIncident(title="Old", retention_until=now - dt.timedelta(days=1), last_seen_at=now)
    session.add(incident)
    await session.flush()
    item = await make_item(session, source, incident_id=incident.id, status="relevant")
    item_id = item.id
    await session.commit()

    await privacy.purge_expired(session, now=now)
    await session.commit()

    linked = await session.scalar(select(RegionalItem.incident_id).where(RegionalItem.id == item_id))
    assert linked is None  # ON DELETE SET NULL
