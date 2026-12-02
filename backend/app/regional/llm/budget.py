"""Daily LLM usage counter and call cap (``llm_usage_daily``).

``regional_settings.llm.max_daily_calls`` counts calls (not cache hits) per UTC day and provider. Once it is
reached, no call is made until 00:00 UTC. Usage is written in its own short transaction, so concurrent workers see
the counter at once and a crash after a call still counts it.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import LlmUsageDaily


async def calls_today(session: AsyncSession, provider: str, now: dt.datetime) -> int:
    total = await session.scalar(
        select(func.coalesce(func.sum(LlmUsageDaily.calls), 0)).where(
            LlmUsageDaily.day == now.astimezone(dt.UTC).date(), LlmUsageDaily.provider == provider
        )
    )
    return int(total or 0)


async def usage_today(session: AsyncSession, provider: str, now: dt.datetime) -> dict[str, int]:
    row = (
        await session.execute(
            select(
                func.coalesce(func.sum(LlmUsageDaily.calls), 0),
                func.coalesce(func.sum(LlmUsageDaily.prompt_tokens), 0),
                func.coalesce(func.sum(LlmUsageDaily.output_tokens), 0),
                func.coalesce(func.sum(LlmUsageDaily.errors), 0),
                func.coalesce(func.sum(LlmUsageDaily.cache_hits), 0),
            ).where(LlmUsageDaily.day == now.astimezone(dt.UTC).date(), LlmUsageDaily.provider == provider)
        )
    ).one()
    keys = ("calls", "prompt_tokens", "output_tokens", "errors", "cache_hits")
    return {k: int(v or 0) for k, v in zip(keys, row, strict=True)}


async def record_usage(
    maker: async_sessionmaker[AsyncSession],
    provider: str,
    model: str,
    now: dt.datetime,
    *,
    calls: int = 0,
    prompt_tokens: int = 0,
    output_tokens: int = 0,
    errors: int = 0,
    cache_hits: int = 0,
) -> None:
    values = {
        "calls": calls,
        "prompt_tokens": prompt_tokens,
        "output_tokens": output_tokens,
        "errors": errors,
        "cache_hits": cache_hits,
    }
    async with maker() as session:
        stmt = insert(LlmUsageDaily).values(day=now.astimezone(dt.UTC).date(), provider=provider, model=model, **values)
        await session.execute(
            stmt.on_conflict_do_update(
                index_elements=[LlmUsageDaily.day, LlmUsageDaily.provider, LlmUsageDaily.model],
                set_={k: getattr(LlmUsageDaily, k) + getattr(stmt.excluded, k) for k in values},
            )
        )
        await session.commit()
