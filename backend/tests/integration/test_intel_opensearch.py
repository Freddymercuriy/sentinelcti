"""OpenSearch sync from Postgres: per-IOC indexing (outbox path) and the full zero-downtime rebuild."""

import datetime as dt
import json
import uuid

import httpx
import pytest
import respx
from sqlalchemy import func, select

from app.intel import opensearch as osx
from app.models import EventOutbox
from tests.helpers.intel_factories import (
    OS_URL,
    bulk_actions,
    make_feed_source,
    make_intel_ioc,
    opensearch_bulk_responder,
    os_fixture,
)

BULK = f"{OS_URL}/_bulk"


@pytest.fixture
def os_client():
    return osx.OpenSearchClient(OS_URL, alias="sentinel-iocs")


@respx.mock
async def test_index_iocs_upserts_current_rows_and_deletes_vanished_ones(session, os_client):
    urlhaus = await make_feed_source(session, "urlhaus")
    otx = await make_feed_source(session, "otx")
    ioc = await make_intel_ioc(
        session, "domain", "c2.evil.example", confidence=77, sources=(urlhaus, otx), tags=["c2"], tlp="amber"
    )
    gone = uuid.uuid4()
    route = respx.post(BULK, params={"require_alias": "true"}).mock(side_effect=opensearch_bulk_responder())

    async with os_client:
        result = await osx.index_iocs(session, os_client, [ioc.id, gone, ioc.id])

    assert result == osx.BulkResult(indexed=1, deleted=1)
    actions = [a for call in route.calls for a in bulk_actions(call.request)]
    assert [(a, m["_id"]) for a, m, _ in actions] == [("index", str(ioc.id)), ("delete", str(gone))]
    doc = actions[0][2]
    assert doc == osx.document_for(ioc, ["otx", "urlhaus"])
    assert doc["confidence"] == 77 and doc["tlp"] == "amber" and doc["sources"] == ["otx", "urlhaus"]


@respx.mock
async def test_index_iocs_with_no_ids_does_nothing(session, os_client):
    async with os_client:
        assert await osx.index_iocs(session, os_client, []) == osx.BulkResult()
    assert not respx.calls


async def test_iter_documents_walks_every_ioc_in_id_order(session):
    created = [await make_intel_ioc(session, "domain", f"host{i}.evil.example") for i in range(5)]
    batches = [batch async for batch in osx.iter_documents(session, batch_size=2)]
    assert [len(b) for b in batches] == [2, 2, 1]
    assert [d["id"] for b in batches for d in b] == sorted(str(i.id) for i in created)


async def test_document_dates_are_utc_iso8601(session):
    seen = dt.datetime(2026, 11, 1, 10, 0, tzinfo=dt.UTC)
    ioc = await make_intel_ioc(session, "ipv4", "45.61.49.78", last_seen=seen)
    (batch,) = [b async for b in osx.iter_documents(session)]
    (doc,) = batch
    assert doc["id"] == str(ioc.id)
    assert doc["last_seen"] == "2026-11-01T10:00:00+00:00"
    assert json.loads(json.dumps(doc)) == doc


# --------------------------------------------------------------------------- full rebuild

STARTED = dt.datetime(2026, 11, 26, 2, 0, tzinfo=dt.UTC)
NEW_INDEX = "sentinel-iocs-v1-20261126020000"


def mock_rebuild(*, old_alias: bool = True, bulk_template: str = "bulk_item_ok"):
    """respx routes for a rebuild, by name (the alias-scoped catch-up route must be registered first)."""
    catch_up = respx.post(BULK, params={"require_alias": "true"}).mock(side_effect=opensearch_bulk_responder())
    return {
        "catch_up": catch_up,
        "load": respx.post(BULK).mock(side_effect=opensearch_bulk_responder(bulk_template)),
        "create": respx.put(f"{OS_URL}/{NEW_INDEX}").mock(
            return_value=httpx.Response(200, json={**os_fixture("create_index"), "index": NEW_INDEX})
        ),
        "refresh": respx.post(f"{OS_URL}/{NEW_INDEX}/_refresh").mock(
            return_value=httpx.Response(200, json=os_fixture("refresh"))
        ),
        "get_alias": respx.get(f"{OS_URL}/_alias/sentinel-iocs").mock(
            return_value=httpx.Response(200, json=os_fixture("get_alias"))
            if old_alias
            else httpx.Response(404, json=os_fixture("alias_missing"))
        ),
        "aliases": respx.post(f"{OS_URL}/_aliases").mock(
            return_value=httpx.Response(200, json=os_fixture("acknowledged"))
        ),
        "drop_old": respx.delete(f"{OS_URL}/sentinel-iocs-v1").mock(
            return_value=httpx.Response(200, json=os_fixture("acknowledged"))
        ),
        "drop_new": respx.delete(f"{OS_URL}/{NEW_INDEX}").mock(
            return_value=httpx.Response(200, json=os_fixture("acknowledged"))
        ),
    }


@respx.mock
async def test_rebuild_loads_a_fresh_index_swaps_the_alias_and_drops_the_old_index(session, os_client, monkeypatch):
    monkeypatch.setattr(osx, "BULK_CHUNK", 2)
    iocs = [await make_intel_ioc(session, "domain", f"n{i}.evil.example") for i in range(3)]
    routes = mock_rebuild()

    async with os_client:
        result = await osx.reindex_all(session, os_client, now=STARTED, batch_size=2)

    assert result == osx.ReindexResult(
        status="ok", index=NEW_INDEX, indexed=3, caught_up=0, removed=("sentinel-iocs-v1",)
    )
    assert json.loads(routes["create"].calls.last.request.content) == osx.INDEX_BODY  # no alias until loaded
    loaded = [a for call in routes["load"].calls for a in bulk_actions(call.request)]
    assert {m["_index"] for _, m, _ in loaded} == {NEW_INDEX}
    assert sorted(m["_id"] for _, m, _ in loaded) == sorted(str(i.id) for i in iocs)
    assert routes["refresh"].called
    assert json.loads(routes["aliases"].calls.last.request.content) == {
        "actions": [
            {"remove": {"index": "sentinel-iocs-v1", "alias": "sentinel-iocs"}},
            {"add": {"index": NEW_INDEX, "alias": "sentinel-iocs"}},
        ]
    }
    assert routes["drop_old"].called and not routes["drop_new"].called
    assert not routes["catch_up"].called


@respx.mock
async def test_first_rebuild_creates_the_alias(session, os_client):
    await make_intel_ioc(session)
    routes = mock_rebuild(old_alias=False)
    async with os_client:
        result = await osx.reindex_all(session, os_client, now=STARTED)
    assert result.removed == ()
    assert json.loads(routes["aliases"].calls.last.request.content) == {
        "actions": [{"add": {"index": NEW_INDEX, "alias": "sentinel-iocs"}}]
    }
    assert not routes["drop_old"].called


@respx.mock
async def test_rebuild_catches_up_ioc_events_delivered_while_it_ran(session, os_client):
    during = await make_intel_ioc(session, "domain", "during.evil.example")
    before = await make_intel_ioc(session, "domain", "before.evil.example")
    gone = uuid.uuid4()

    def event(ioc_id, status, processed_at):
        return EventOutbox(
            event_type="ioc.updated",
            entity_type="ioc",
            entity_id=str(ioc_id),
            payload={"ioc_id": str(ioc_id)},
            status=status,
            processed_at=processed_at,
        )

    session.add_all(
        [
            event(during.id, "done", STARTED + dt.timedelta(minutes=3)),  # may have hit the old index
            event(before.id, "done", STARTED - dt.timedelta(days=1)),  # already in Postgres when loading
            event(gone, "pending", None),  # in flight: may be written to the old index
        ]
    )
    await session.flush()
    routes = mock_rebuild()

    async with os_client:
        result = await osx.reindex_all(session, os_client, now=STARTED)

    assert result.caught_up == 2
    caught = [(a, m) for call in routes["catch_up"].calls for a, m, _ in bulk_actions(call.request)]
    assert caught == [
        ("index", {"_index": "sentinel-iocs", "_id": str(during.id)}),
        ("delete", {"_index": "sentinel-iocs", "_id": str(gone)}),
    ]


@respx.mock
async def test_failed_rebuild_keeps_the_alias_and_removes_the_new_index(session, os_client):
    await make_intel_ioc(session)
    routes = mock_rebuild(bulk_template="bulk_item_mapping_error")
    async with os_client:
        with pytest.raises(osx.OpenSearchError):
            await osx.reindex_all(session, os_client, now=STARTED)
    assert routes["drop_new"].called
    assert not routes["aliases"].called and not routes["drop_old"].called


@respx.mock
async def test_concurrent_rebuild_is_skipped(session, sessionmaker, os_client):
    async with sessionmaker() as other:
        await other.execute(select(func.pg_advisory_xact_lock(osx.REINDEX_LOCK_KEY)))
        async with os_client:
            result = await osx.reindex_all(session, os_client, now=STARTED)
        await other.rollback()
    assert result == osx.ReindexResult(status="skipped")
    assert not respx.calls
