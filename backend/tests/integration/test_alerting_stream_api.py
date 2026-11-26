"""GET /api/v1/stream over HTTP: auth, permission, content type and headers, plus one end-to-end delivery.

httpx's ASGITransport only returns a response once it is complete, so every test caps the stream lifetime
(``sse.MAX_STREAM_SECONDS``) and bounds the request with a timeout. Frame-level behaviour (keepalive cadence,
disconnects, malformed messages) is unit-tested in tests/unit/test_alerting_sse.py.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from app.alerting import sse
from app.core.events import REALTIME_CHANNEL
from tests.helpers.alerting_factories import emit_and_dispatch, kev_added_payload

STREAM = "/api/v1/stream"
REQUEST_TIMEOUT = 5.0  # seconds


def sse_events(body: str) -> list[tuple[str, Any]]:
    events = []
    for block in body.split("\n\n"):
        lines = block.split("\n")
        if len(lines) == 2 and lines[0].startswith("event: ") and lines[1].startswith("data: "):
            events.append((lines[0].removeprefix("event: "), json.loads(lines[1].removeprefix("data: "))))
    return events


async def wait_for_subscriber(redis: Any) -> None:
    for _ in range(int(REQUEST_TIMEOUT / 0.01)):
        [(_, count)] = await redis.pubsub_numsub(REALTIME_CHANNEL)
        if count:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("GET /stream never subscribed to the realtime channel")


async def test_stream_requires_dashboard_read_and_serves_text_event_stream(client, make_client, monkeypatch):
    monkeypatch.setattr(sse, "MAX_STREAM_SECONDS", 0.2)

    assert (await client.get(STREAM)).status_code == 401
    denied = await (await make_client("service_reader")).get(STREAM)
    assert (denied.status_code, denied.json()["error"]["code"]) == (403, "forbidden")

    r = await asyncio.wait_for((await make_client("viewer")).get(STREAM), REQUEST_TIMEOUT)

    assert r.status_code == 200
    assert r.headers["content-type"].split(";")[0] == "text/event-stream"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-accel-buffering"] == "no"
    assert r.text.startswith(": keepalive\n\n")


async def test_stream_delivers_the_alert_created_by_the_engine(
    make_client, session, sessionmaker, fake_redis, monkeypatch
):
    monkeypatch.setattr(sse, "MAX_STREAM_SECONDS", 1.0)
    analyst = await make_client("analyst")
    request = asyncio.create_task(analyst.get(STREAM))
    await wait_for_subscriber(fake_redis)

    # The seeded "New CISA KEV entry" rule matches every vuln.kev_added event.
    await emit_and_dispatch(session, sessionmaker, "vuln.kev_added", kev_added_payload())
    r = await asyncio.wait_for(request, REQUEST_TIMEOUT)

    created = [data for event, data in sse_events(r.text) if event == "alert.created"]
    assert len(created) == 1
    assert (created[0]["event_type"], created[0]["rule"]["name"]) == ("vuln.kev_added", "New CISA KEV entry")
    assert created[0]["status"] == "new"
