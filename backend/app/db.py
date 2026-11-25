"""Async SQLAlchemy engine/session management.

The engine is created lazily in the running event loop. API: one engine per process (lifespan).
Celery workers: one persistent event loop per process (``app.workers.runtime``) so pooled asyncpg
connections stay bound to the same loop.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.config import get_settings

_engine: AsyncEngine | None = None
_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def init_engine(url: str | None = None, **kwargs: Any) -> AsyncEngine:
    global _engine, _sessionmaker
    s = get_settings()
    options: dict[str, Any] = {"pool_pre_ping": True, "echo": s.database_echo}
    if "poolclass" not in kwargs:
        options["pool_size"] = s.database_pool_size
    options.update(kwargs)
    _engine = create_async_engine(url or s.database_url, **options)
    _sessionmaker = async_sessionmaker(_engine, expire_on_commit=False)
    return _engine


def engine_initialized() -> bool:
    return _engine is not None


def get_engine() -> AsyncEngine:
    if _engine is None:
        init_engine()
    assert _engine is not None
    return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    if _sessionmaker is None:
        init_engine()
    assert _sessionmaker is not None
    return _sessionmaker


async def dispose_engine() -> None:
    global _engine, _sessionmaker
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _sessionmaker = None


async def get_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency: one session per request; commit explicitly in the route/service."""
    async with get_sessionmaker()() as session:
        yield session
