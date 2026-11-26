"""Per-source mutual exclusion for feed runs.

A PostgreSQL *session-level* advisory lock held on a dedicated AUTOCOMMIT connection for the whole run:
no idle-in-transaction connection, nothing to expire, and the lock disappears with the connection if a
worker dies mid-run. The two-int form ``(class id, key)`` keeps these locks apart from any other advisory
lock in the database.
"""

from __future__ import annotations

import logging
import zlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text

from app.db import get_engine

logger = logging.getLogger(__name__)

LOCK_CLASS_ID = 0x5E17  # namespace for feed-run locks
_LOCK = text("SELECT pg_try_advisory_lock(:class_id, :key)")
_UNLOCK = text("SELECT pg_advisory_unlock(:class_id, :key)")


def lock_key(source_key: str) -> int:
    """Stable signed int4 derived from the feed key."""
    value = zlib.crc32(source_key.encode())
    return value - (1 << 32) if value >= (1 << 31) else value


@asynccontextmanager
async def source_lock(source_key: str) -> AsyncIterator[bool]:
    """Yields ``True`` when this process now owns the source, ``False`` if another run holds it."""
    params = {"class_id": LOCK_CLASS_ID, "key": lock_key(source_key)}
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
