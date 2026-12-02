"""Per-source mutual exclusion for feed runs.

A PostgreSQL *session-level* advisory lock held on a dedicated AUTOCOMMIT connection for the whole run:
no idle-in-transaction connection, nothing to expire, and the lock disappears with the connection if a
worker dies mid-run.

The key is a signed int8 taken from the first 8 bytes of ``sha256("sentinel:feed-source:" + key)`` and used with
the single-argument ``pg_try_advisory_lock(bigint)``: with hundreds of sources (one per Telegram channel or RSS
feed) a 32-bit CRC would make collisions plausible, 64 bits make them negligible. The prefix keeps these keys
apart from the other bigint advisory locks in the database (which hash different labels).
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text

from app.db import get_engine

logger = logging.getLogger(__name__)

LOCK_NAMESPACE = b"sentinel:feed-source:"
_LOCK = text("SELECT pg_try_advisory_lock(CAST(:key AS bigint))")
_UNLOCK = text("SELECT pg_advisory_unlock(CAST(:key AS bigint))")


def lock_key(source_key: str) -> int:
    """Stable signed int8 derived from the feed source key."""
    digest = hashlib.sha256(LOCK_NAMESPACE + source_key.encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


@asynccontextmanager
async def source_lock(source_key: str) -> AsyncIterator[bool]:
    """Yields ``True`` when this process now owns the source, ``False`` if another run holds it."""
    params = {"key": lock_key(source_key)}
    conn = await get_engine().connect()
    acquired = False
    try:
        await conn.execution_options(isolation_level="AUTOCOMMIT")
        acquired = bool(await conn.scalar(_LOCK, params))
        yield acquired
    finally:
        try:
            if acquired:
                await conn.execute(_UNLOCK, params)
        except Exception:  # a broken connection: dropping it releases the session lock server-side
            logger.warning("could not release feed lock; discarding the connection", extra={"source_key": source_key})
            await conn.invalidate()
        finally:
            await conn.close()
