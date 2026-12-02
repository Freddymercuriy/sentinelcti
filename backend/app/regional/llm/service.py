"""The LLM refinement step of the pipeline: every condition, the cache, the cap, the lock and the fallbacks.

``refine`` returns a ``Refinement``: a post-validated result, or ``None`` with a reason code. The model is called
only when **all** hold: LLM enabled in settings; a provider configured (``SENTINEL_REGIONAL_LLM_URL``) and healthy
(reachable, model present; checked once per service instance); the item passes the gates of
``app.regional.llm.gate`` (onion content never, Telegram content only with the owner's legal flag); the daily call
cap is not reached; the single in-flight lock is free within the call timeout. Any failure (timeout, invalid
answer, provider down) is a reason code; the caller keeps the rules result. Reason codes and counters never carry
text from the item.
"""

from __future__ import annotations

import asyncio
import datetime as dt
from collections import Counter
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import get_settings
from app.regional.dictionary import Matcher
from app.regional.llm import budget, cache, lock
from app.regional.llm.base import ClassifyInput, ClassifyOutput, LLMProvider, ProviderError
from app.regional.llm.gate import llm_gate
from app.regional.llm.ollama import OllamaProvider
from app.regional.llm.validate import Validated, post_validate

DEFAULT_MAX_DAILY_CALLS = 500


def model_name(llm_settings: dict[str, Any]) -> str:
    return str(llm_settings.get("model") or get_settings().regional_llm_model)


def build_provider(llm_settings: dict[str, Any]) -> LLMProvider | None:
    """The configured provider, or ``None`` when no model host is configured."""
    settings = get_settings()
    if (llm_settings.get("provider") or "ollama") != "ollama" or not settings.regional_llm_url:
        return None
    return OllamaProvider(
        settings.regional_llm_url, model_name(llm_settings), timeout=settings.regional_llm_timeout_seconds
    )


@dataclass
class Refinement:
    result: Validated | None
    note: str | None = None  # why there is no result (llm_disabled, llm_cap_reached, llm_timeout ...)
    model: str | None = None
    cached: bool = False


class LlmService:
    def __init__(
        self,
        llm_settings: dict[str, Any],
        provider: LLMProvider | None,
        matcher: Matcher,
        maker: async_sessionmaker[AsyncSession],
        *,
        redis: Any = None,
        lock_wait: float | None = None,
        sleep: Any = asyncio.sleep,
    ) -> None:
        self.settings = llm_settings
        self.provider = provider
        self.matcher = matcher
        self.maker = maker
        self.redis = redis
        self.timeout = get_settings().regional_llm_timeout_seconds
        self.lock_wait = self.timeout if lock_wait is None else lock_wait
        self.sleep = sleep
        self.stats: Counter[str] = Counter()
        self._health: str | bool | None = False  # False = not checked yet

    @property
    def enabled(self) -> bool:
        return self.settings.get("enabled") is True

    @property
    def max_daily_calls(self) -> int:
        return int(self.settings.get("max_daily_calls") or DEFAULT_MAX_DAILY_CALLS)

    async def unavailable(self) -> str | None:
        """A reason code when no call can be made at all, else ``None`` (health checked once)."""
        if not self.enabled:
            return "llm_disabled"
        if self.provider is None:
            return "llm_not_configured"
        if self._health is False:
            health = await self.provider.health()
            self._health = (
                None
                if health.reachable and health.model_present
                else ("llm_unreachable" if not health.reachable else "llm_model_missing")
            )
        return self._health if isinstance(self._health, str) else None

    def _note(self, code: str) -> Refinement:
        self.stats[code] += 1
        return Refinement(result=None, note=code)

    async def refine(
        self, session: AsyncSession, inp: ClassifyInput, *, connector: str, now: dt.datetime
    ) -> Refinement:
        if (gate := llm_gate(connector, self.settings)) is not None:
            return self._note(gate)  # checked first (onion: always): no health check, cache lookup or call at all
        if (reason := await self.unavailable()) is not None:
            return self._note(reason)
        assert self.provider is not None
        provider, model = self.provider.name, self.provider.model
        key = cache.cache_key(provider, model, inp)
        hit = await cache.cached(session, key, now)
        if hit is not None:
            try:
                output = ClassifyOutput.model_validate(hit)
            except ValidationError:
                output = None
            if output is not None:
                await budget.record_usage(self.maker, provider, model, now, cache_hits=1)
                self.stats["llm_cache_hit"] += 1
                return self._validated(output, inp, model, cached=True)
        if await budget.calls_today(session, provider, now) >= self.max_daily_calls:
            return self._note("llm_cap_reached")
        async with lock.inflight(ttl=self.timeout, wait=self.lock_wait, redis=self.redis, sleep=self.sleep) as ok:
            if not ok:
                return self._note("llm_busy")
            # re-check under the lock: another worker may have used the last call meanwhile
            async with self.maker() as fresh:
                if await budget.calls_today(fresh, provider, now) >= self.max_daily_calls:
                    return self._note("llm_cap_reached")
            try:
                result = await self.provider.classify(inp.truncated())
            except ProviderError as exc:
                await budget.record_usage(self.maker, provider, model, now, calls=1, errors=1)
                return self._note(exc.code)
        await budget.record_usage(
            self.maker,
            provider,
            model,
            now,
            calls=1,
            prompt_tokens=result.prompt_tokens,
            output_tokens=result.output_tokens,
        )
        await cache.store(self.maker, key, result.output.model_dump(), now)
        self.stats["llm_call"] += 1
        return self._validated(result.output, inp, result.model, cached=False)

    def _validated(self, output: ClassifyOutput, inp: ClassifyInput, model: str, *, cached: bool) -> Refinement:
        validated = post_validate(output, inp, self.matcher)
        self.stats.update(validated.reasons)
        return Refinement(result=validated, model=model, cached=cached)

    async def aclose(self) -> None:
        closer = getattr(self.provider, "aclose", None)
        if closer is not None:
            await closer()
