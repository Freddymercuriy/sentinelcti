"""SSE generator behind ``GET /stream``: Redis pub/sub -> ``event:``/``data:`` frames, keepalives, clean shutdown.

Driven directly (fakeredis) because httpx's ASGITransport buffers whole responses.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import anyio
import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from app.alerting import sse
from app.core import events
from app.core.events import REALTIME_CHANNEL

KEEPALIVE = ": keepalive\n\n"
FRAME_TIMEOUT = 2.0  # seconds; every wait in these tests is bounded
ALERT_SUMMARY: dict[str, Any] = {
    "id": "7d1c6a52-3f0e-4a8e-9a43-1f5b2b8f6c11",
    "title": "CVE-2024-3400 (KEV) on fw01.example.com",
    "severity": "critical",
    "risk_score": 100,
    "status": "new",
    "event_type": "vuln.asset_match",
    "rule": {"id": "0b6f9a8e-1c2d-4e5f-8a9b-0c1d2e3f4a5b", "name": "KEV vulnerability on organization asset"},
    "asset": {"id": "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d", "value": "fw01.example.com", "criticality": 5},
    "attack_techniques": ["T1190"],
    "tags": [],
    "occurrences": 1,
    "first_seen_at": "2026-11-26T10:00:00Z",
    "last_seen_at": "2026-11-26T10:00:00Z",
    "assignee": None,
    "created_at": "2026-11-26T10:00:00Z",
}


async def subscribers(redis: Any) -> int:
    [(_, count)] = await redis.pubsub_numsub(REALTIME_CHANNEL)
    return int(count)


async def next_frame(stream: Any) -> str:
    return await asyncio.wait_for(anext(stream), FRAME_TIMEOUT)


async def drain(stream: Any) -> list[str]:
    async def collect() -> list[str]:
        return [frame async for frame in stream]

    return await asyncio.wait_for(collect(), FRAME_TIMEOUT)


def parse(frame: str) -> tuple[str, Any]:
    """One SSE event: exactly an ``event:`` line and a ``data:`` line, then a blank line."""
    assert frame.endswith("\n\n"), frame
    event_line, data_line = frame[:-2].split("\n")
    assert event_line.startswith("event: ") and data_line.startswith("data: "), frame
    return event_line.removeprefix("event: "), json.loads(data_line.removeprefix("data: "))


def test_defaults_match_the_contract():
    assert sse.KEEPALIVE_SECONDS == 15
    assert sse.SSE_HEADERS == {"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
    assert 0 < sse.MAX_STREAM_SECONDS <= 1800  # bounded so a revoked session cannot listen forever


async def test_opens_with_a_keepalive_once_subscribed(fake_redis):
    stream = sse.event_stream(fake_redis)

    assert await next_frame(stream) == KEEPALIVE
    assert await subscribers(fake_redis) == 1

    await stream.aclose()
    assert await subscribers(fake_redis) == 0


async def test_forwards_realtime_messages_as_event_and_data_frames(fake_redis):
    stream = sse.event_stream(fake_redis)
    await next_frame(stream)

    await events.publish_realtime("alert.created", ALERT_SUMMARY)
    await events.publish_realtime(
        "feed.run_finished", {"source_key": "cisa_kev", "status": "success", "created": 3, "updated": 1}
    )
    await events.publish_realtime(
        "exposure.detected", {"id": "3f2b8c1e-9d4a-4f6b-8e2c-7a1d5b9c0e4f", "severity": "high"}
    )
    frames = [await next_frame(stream) for _ in range(3)]

    assert frames[0] == f"event: alert.created\ndata: {json.dumps(ALERT_SUMMARY, separators=(',', ':'))}\n\n"
    assert [parse(frame) for frame in frames] == [
        ("alert.created", ALERT_SUMMARY),
        ("feed.run_finished", {"source_key": "cisa_kev", "status": "success", "created": 3, "updated": 1}),
        ("exposure.detected", {"id": "3f2b8c1e-9d4a-4f6b-8e2c-7a1d5b9c0e4f", "severity": "high"}),
    ]
    await stream.aclose()


async def test_newlines_in_data_cannot_forge_frames(fake_redis):
    stream = sse.event_stream(fake_redis)
    await next_frame(stream)
    data = {"title": "first line\nevent: alert.created\r\ndata: {}\n\nsecond line"}

    await events.publish_realtime("alert.updated", data)

    assert parse(await next_frame(stream)) == ("alert.updated", data)
    await stream.aclose()


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[1, 2]",
        json.dumps({"data": {"id": "x"}}),
        json.dumps({"type": 42, "data": {}}),
        json.dumps({"type": "alert.created\nevent: forged", "data": {}}),
        json.dumps({"type": "Alert Created", "data": {}}),
        json.dumps({"type": "alert." + "x" * 64, "data": {}}),
    ],
)
async def test_drops_malformed_or_unsafe_messages(fake_redis, raw):
    stream = sse.event_stream(fake_redis)
    await next_frame(stream)

    await fake_redis.publish(REALTIME_CHANNEL, raw)
    await events.publish_realtime("alert.updated", {"id": "x"})

    assert parse(await next_frame(stream)) == ("alert.updated", {"id": "x"})
    await stream.aclose()


async def test_sends_a_keepalive_comment_every_interval(fake_redis):
    stream = sse.event_stream(fake_redis, keepalive_seconds=0.05)
    loop = asyncio.get_running_loop()
    assert await next_frame(stream) == KEEPALIVE
    started = loop.time()

    assert [await next_frame(stream), await next_frame(stream)] == [KEEPALIVE, KEEPALIVE]
    assert loop.time() - started >= 0.08  # two intervals, not a busy loop
    await stream.aclose()


async def test_stops_and_unsubscribes_when_the_client_disconnects(fake_redis):
    gone = asyncio.Event()

    async def is_disconnected() -> bool:
        return gone.is_set()

    stream = sse.event_stream(fake_redis, is_disconnected=is_disconnected, poll_seconds=0.02)
    await next_frame(stream)
    gone.set()

    assert await drain(stream) == []
    assert await subscribers(fake_redis) == 0


async def test_ends_after_the_maximum_duration(fake_redis):
    stream = sse.event_stream(fake_redis, max_seconds=0.1, keepalive_seconds=60)

    assert await drain(stream) == [KEEPALIVE]
    assert await subscribers(fake_redis) == 0


async def test_unsubscribes_when_the_consuming_task_is_cancelled(fake_redis):
    stream = sse.event_stream(fake_redis)
    await next_frame(stream)

    async def wait_for_a_frame() -> str:
        return await anext(stream)

    waiting = asyncio.create_task(wait_for_a_frame())
    await asyncio.sleep(0.05)

    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    assert await subscribers(fake_redis) == 0


class _PubSub:
    """Stands in for ``redis.asyncio`` PubSub; ``io_seconds`` simulates the network round trip of each command."""

    def __init__(
        self,
        *,
        subscribe_error: Exception | None = None,
        read_error: Exception | None = None,
        io_seconds: float = 0.0,
    ) -> None:
        self.subscribe_error, self.read_error, self.io_seconds = subscribe_error, read_error, io_seconds
        self.unsubscribed = self.closed = False

    async def subscribe(self, *channels: str) -> None:
        await anyio.sleep(self.io_seconds)
        if self.subscribe_error:
            raise self.subscribe_error

    async def get_message(self, **kwargs: Any) -> None:
        if self.read_error:
            raise self.read_error
        await anyio.sleep(kwargs.get("timeout") or 0)  # idle channel: wait out the poll timeout

    async def unsubscribe(self, *channels: str) -> None:
        await anyio.sleep(self.io_seconds)
        self.unsubscribed = True

    async def aclose(self) -> None:
        await anyio.sleep(self.io_seconds)
        self.closed = True


class _Redis:
    def __init__(self, pubsub: _PubSub) -> None:
        self._pubsub = pubsub

    def pubsub(self, **kwargs: Any) -> _PubSub:
        return self._pubsub


async def test_cleanup_survives_level_triggered_anyio_cancellation():
    """Starlette cancels the response task group on disconnect; cleanup that awaits Redis I/O must still finish."""
    pubsub = _PubSub(io_seconds=0.01)
    stream = sse.event_stream(_Redis(pubsub))
    await next_frame(stream)

    with anyio.move_on_after(0.05):
        await anext(stream)

    assert (pubsub.unsubscribed, pubsub.closed) == (True, True)


async def test_ends_quietly_when_redis_is_unreachable():
    pubsub = _PubSub(subscribe_error=RedisConnectionError("Error 111 connecting to redis:6379. Connection refused."))

    assert await drain(sse.event_stream(_Redis(pubsub))) == []
    assert (pubsub.unsubscribed, pubsub.closed) == (False, True)


async def test_ends_quietly_when_the_subscription_drops():
    pubsub = _PubSub(read_error=RedisConnectionError("Connection closed by server."))

    assert await drain(sse.event_stream(_Redis(pubsub))) == [KEEPALIVE]
    assert (pubsub.unsubscribed, pubsub.closed) == (True, True)
