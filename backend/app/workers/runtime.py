"""Async runtime for Celery workers: one persistent event loop per worker process.

SQLAlchemy/asyncpg pools and the Redis client bind to the loop that created them, so every task in a
process must run on the same loop. After fork, children drop inherited clients and build their own.
"""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any

from celery.signals import worker_process_init

_loop: asyncio.AbstractEventLoop | None = None


def run_async[T](coro: Coroutine[Any, Any, T]) -> T:
    global _loop
    if _loop is None or _loop.is_closed():
        _loop = asyncio.new_event_loop()
        asyncio.set_event_loop(_loop)
    return _loop.run_until_complete(coro)


@worker_process_init.connect
def _after_fork(**_: Any) -> None:
    global _loop
    from app import db
    from app.config import get_settings
    from app.core import redis as redis_mod
    from app.logging_config import configure_logging

    _loop = None
    db._engine = None  # inherited pools belong to the parent; never reuse across processes
    db._sessionmaker = None
    redis_mod.set_redis(None)
    s = get_settings()
    configure_logging(s.log_level, json_output=s.log_json)
