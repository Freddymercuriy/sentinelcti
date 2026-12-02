"""Single in-flight LLM call across all workers (the host has one GPU).

A Redis key ``regional:llm:inflight`` set with ``NX`` and a millisecond expiry (the call timeout plus a margin, so a
dead worker cannot block the queue for long) and a random token; release deletes the key only when it still holds
our token (``WATCH``/``MULTI``, no Lua). A waiter polls every 0.5 s up to ``wait`` seconds and then gives up
(the item falls back to the rules with reason ``llm_busy``).
"""

from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from redis.exceptions import WatchError

from app.core.redis import get_redis

KEY = "regional:llm:inflight"
POLL_SECONDS = 0.5
MARGIN_SECONDS = 30.0


@asynccontextmanager
async def inflight(
    *,
    ttl: float,
    wait: float,
    redis: Any = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> AsyncIterator[bool]:
    """``async with inflight(ttl=..., wait=...) as acquired``; ``acquired`` is False when the wait ran out."""
    client = redis or get_redis()
    token = secrets.token_hex(16)
    deadline = clock() + max(0.0, wait)
    acquired = False
    while True:
        if await client.set(KEY, token, nx=True, px=int((ttl + MARGIN_SECONDS) * 1000)):
            acquired = True
            break
        if clock() >= deadline:
            break
        await sleep(POLL_SECONDS)
    try:
        yield acquired
    finally:
        if acquired:
            await _release(client, token)


async def _release(client: Any, token: str) -> None:
    async with client.pipeline(transaction=True) as pipe:
        try:
            await pipe.watch(KEY)
            current = await pipe.get(KEY)
            if current is None or (current.decode() if isinstance(current, bytes) else current) != token:
                await pipe.unwatch()
                return
            pipe.multi()
            pipe.delete(KEY)
            await pipe.execute()
        except WatchError:  # the key changed (expired and re-taken): not ours any more
            return
