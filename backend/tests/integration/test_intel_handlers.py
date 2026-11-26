"""Intel outbox handlers: ioc.created / ioc.updated keep the derived OpenSearch index in sync."""

import httpx
import respx

from app.core import events
from app.intel import handlers, opensearch
from app.models import EventOutbox
from tests.helpers.intel_factories import (
    OS_URL,
    bulk_actions,
    make_feed_source,
    make_intel_ioc,
    opensearch_bulk_responder,
)

BULK = f"{OS_URL}/_bulk"


def event_for(ioc, event_type="ioc.updated"):
    return EventOutbox(event_type=event_type, entity_type="ioc", entity_id=str(ioc.id), payload={"ioc_id": str(ioc.id)})


def test_handler_is_registered_for_ioc_created_and_updated():
    events.load_handlers()
    registry = events.default_registry()
    for event_type in ("ioc.created", "ioc.updated"):
        assert handlers.index_ioc in registry.matching(event_type)
    assert handlers.index_ioc not in registry.matching("ioc.asset_match")


@respx.mock
async def test_handler_is_a_no_op_when_opensearch_is_disabled(session):
    ioc = await make_intel_ioc(session)
    await handlers.index_ioc(session, event_for(ioc, "ioc.created"))
    assert not respx.calls


@respx.mock
async def test_handler_indexes_the_current_row(session, settings_env):
    settings_env(opensearch_url=OS_URL, opensearch_index="sentinel-iocs")
    source = await make_feed_source(session, "threatfox")
    ioc = await make_intel_ioc(session, "url", "http://evil.example/gate.php", sources=(source,), status="active")
    ioc.status = "false_positive"  # the document reflects Postgres at delivery time, not the event payload
    await session.flush()
    route = respx.post(BULK, params={"require_alias": "true"}).mock(side_effect=opensearch_bulk_responder())

    await handlers.index_ioc(session, event_for(ioc))

    ((action, meta, doc),) = bulk_actions(route.calls.last.request)
    assert (action, meta) == ("index", {"_index": "sentinel-iocs", "_id": str(ioc.id)})
    assert doc == opensearch.document_for(ioc, ["threatfox"])
    assert doc["status"] == "false_positive"


@respx.mock
async def test_handler_failure_propagates_so_the_outbox_retries(session, settings_env):
    settings_env(opensearch_url=OS_URL)
    ioc = await make_intel_ioc(session)
    respx.post(BULK).mock(return_value=httpx.Response(500, json={"error": {"type": "exception"}, "status": 500}))
    try:
        await handlers.index_ioc(session, event_for(ioc))
    except opensearch.OpenSearchError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected OpenSearchError")


@respx.mock
async def test_malformed_event_is_skipped(session, settings_env):
    settings_env(opensearch_url=OS_URL)
    bad = EventOutbox(event_type="ioc.updated", entity_type="ioc", entity_id="not-a-uuid", payload={})
    await handlers.index_ioc(session, bad)
    assert not respx.calls


@respx.mock
async def test_dispatcher_delivers_ioc_events_to_the_index(session, sessionmaker, settings_env):
    settings_env(opensearch_url=OS_URL)
    ioc = await make_intel_ioc(session, "ipv4", "45.61.49.78")
    await events.emit(session, "ioc.created", entity_type="ioc", entity_id=ioc.id, payload={"ioc_id": str(ioc.id)})
    await session.commit()
    route = respx.post(BULK).mock(side_effect=opensearch_bulk_responder())
    registry = events.HandlerRegistry()
    registry.add("ioc.created", handlers.index_ioc)

    assert await events.dispatch_pending(sessionmaker, registry=registry) == 1

    assert [m["_id"] for _, m, _ in bulk_actions(route.calls.last.request)] == [str(ioc.id)]
    session.expire_all()
    (event,) = (await session.execute(EventOutbox.__table__.select())).all()
    assert event.status == "done"
