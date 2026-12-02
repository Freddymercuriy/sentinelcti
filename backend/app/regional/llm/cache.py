"""LLM result cache (``llm_cache``).

Key: ``sha256(PROMPT_VERSION | provider | model | masked input)``. The value is the model's raw answer: the
post-validation runs again on a hit, so dictionary edits apply. Entries live 30 days (``expires_at``); the purge
also enforces the ``llm_cache`` retention class. Stores run in their own short transaction, so a crash after a
call still keeps its answer.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from typing import Any

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import LlmCache
from app.regional.llm.base import ClassifyInput
from app.regional.llm.prompts import PROMPT_VERSION

CACHE_TTL = dt.timedelta(days=30)


def cache_key(provider: str, model: str, inp: ClassifyInput) -> str:
    raw = f"{PROMPT_VERSION}|{provider}|{model}|{inp.fingerprint_text()}"
    return hashlib.sha256(raw.encode()).hexdigest()


async def cached(session: AsyncSession, key: str, now: dt.datetime) -> dict[str, Any] | None:
    row = await session.get(LlmCache, key)
    if row is None or row.expires_at <= now:
        return None
    return dict(row.result)


async def store(maker: async_sessionmaker[AsyncSession], key: str, result: dict[str, Any], now: dt.datetime) -> None:
    async with maker() as session:
        stmt = insert(LlmCache).values(key=key, result=result, created_at=now, expires_at=now + CACHE_TTL)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[LlmCache.key],
                set_={"result": stmt.excluded.result, "created_at": now, "expires_at": stmt.excluded.expires_at},
            )
        )
        await session.commit()
