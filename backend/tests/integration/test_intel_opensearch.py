"""OpenSearch sync from Postgres: per-IOC indexing (outbox path) and the full zero-downtime rebuild."""

import datetime as dt
import json
import uuid

import pytest
import respx

from app.intel import opensearch as osx
from tests.helpers.intel_factories import (
    OS_URL,
    bulk_actions,
    make_feed_source,
    make_intel_ioc,
    opensearch_bulk_responder,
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
