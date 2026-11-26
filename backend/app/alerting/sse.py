"""Server-sent events for ``GET /stream``: Redis pub/sub ``sentinel:events`` -> SSE frames.

* Each pub/sub message ``{"type", "data"}`` (``app.core.events.publish_realtime``) becomes
  ``event: <type>`` + ``data: <JSON>`` + a blank line. ``data`` is re-serialised as compact single-line JSON,
  so newlines inside payload strings stay escaped and can never start a new SSE field; ``type`` must look like
  ``alert.created`` (lowercase, dotted, at most 64 chars). Anything else is dropped.
* A ``: keepalive`` comment opens the stream as soon as the subscription is active (proxies and the browser
  see bytes at once) and is repeated every ``KEEPALIVE_SECONDS``.
* The generator ends on client disconnect (``is_disconnected`` is polled every ``poll_seconds``, and Starlette
  also cancels the response task), after ``max_seconds``, or when Redis fails (logged). EventSource reconnects
  by itself and every reconnect re-runs authentication, so the lifetime cap bounds how long a revoked session
  keeps receiving events.
* Cleanup unsubscribes inside a shielded, time-limited cancel scope, so it completes even while the response
  task is being cancelled (anyio cancellation is level-triggered).

``event_stream`` is a plain async generator, so it is unit-tested with fakeredis; httpx's ASGITransport
buffers whole responses and can only exercise a stream that ends by itself.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from typing import Any

import anyio
from redis.exceptions import RedisError

from app.core.events import REALTIME_CHANNEL

logger = logging.getLogger(__name__)

KEEPALIVE_SECONDS = 15.0
MAX_STREAM_SECONDS = 300.0
POLL_SECONDS = 1.0
CLEANUP_TIMEOUT_SECONDS = 2.0
KEEPALIVE_FRAME = ": keepalive\n\n"
SSE_HEADERS = {"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
_EVENT_TYPE = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")
_MAX_EVENT_TYPE_LENGTH = 64


def format_frame(message: Mapping[str, Any] | None) -> str | None:
    """The SSE frame for one pub/sub message, or None when it is not a well-formed realtime message."""
    if not message or message.get("type") != "message":
        return None
    try:
        envelope = json.loads(message["data"])
    except (KeyError, TypeError, ValueError):
        return None
    if not isinstance(envelope, dict):
        return None
    event_type = envelope.get("type")
    if (
        not isinstance(event_type, str)
        or len(event_type) > _MAX_EVENT_TYPE_LENGTH
        or not _EVENT_TYPE.fullmatch(event_type)
    ):
        return None
    return f"event: {event_type}\ndata: {json.dumps(envelope.get('data'), separators=(',', ':'))}\n\n"


async def event_stream(
    redis: Any,
    *,
    is_disconnected: Callable[[], Awaitable[bool]] | None = None,
    keepalive_seconds: float = KEEPALIVE_SECONDS,
    max_seconds: float | None = MAX_STREAM_SECONDS,
    poll_seconds: float = POLL_SECONDS,
) -> AsyncGenerator[str, None]:
    pubsub = redis.pubsub(ignore_subscribe_messages=True)
    subscribed = False
    try:
        try:
            await pubsub.subscribe(REALTIME_CHANNEL)
        except (RedisError, OSError):
            logger.warning("realtime stream could not subscribe", exc_info=True)
            return
        subscribed = True
        started = time.monotonic()
        deadline = None if max_seconds is None else started + max_seconds
        next_keepalive = started + keepalive_seconds
        yield KEEPALIVE_FRAME
        while True:
            if is_disconnected is not None and await is_disconnected():
                return
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                return
            if now >= next_keepalive:
                next_keepalive += keepalive_seconds
                if next_keepalive <= now:  # the client was slow to read: no burst of overdue keepalives
                    next_keepalive = now + keepalive_seconds
                yield KEEPALIVE_FRAME
                continue
            wait = min(poll_seconds, next_keepalive - now, poll_seconds if deadline is None else deadline - now)
            try:
                message = await pubsub.get_message(timeout=wait)
            except (RedisError, OSError):
                logger.warning("realtime stream lost its subscription", exc_info=True)
                return
            frame = format_frame(message)
            if frame is not None:
                yield frame
    finally:
        await _close(pubsub, subscribed=subscribed)


async def _close(pubsub: Any, *, subscribed: bool) -> None:
    with anyio.move_on_after(CLEANUP_TIMEOUT_SECONDS, shield=True):
        if subscribed:
            try:
                await pubsub.unsubscribe(REALTIME_CHANNEL)
            except (RedisError, OSError):
                logger.info("realtime stream unsubscribe failed", exc_info=True)
        try:
            await pubsub.aclose()
        except (RedisError, OSError):
            logger.info("realtime stream close failed", exc_info=True)
