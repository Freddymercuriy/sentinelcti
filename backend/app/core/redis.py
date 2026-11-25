"""Process-wide async Redis client (sessions, rate limits, pub/sub). Tests inject fakeredis."""

from __future__ import annotations

from typing import Any

import redis.asyncio as aioredis

from app.config import get_settings

_redis: Any = None


def get_redis() -> aioredis.Redis:
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(get_settings().redis_url)
    return _redis


def set_redis(client: Any) -> None:
    global _redis
    _redis = client
