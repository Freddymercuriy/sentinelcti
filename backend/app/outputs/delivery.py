"""Notification delivery: retries with jittered backoff, sanitized errors, ``dead`` after ``MAX_ATTEMPTS``."""

from __future__ import annotations

import random
from collections.abc import Callable

MAX_ATTEMPTS = 6
BACKOFF_SECONDS = (30, 120, 480, 1800, 7200)  # 30 s, 2 m, 8 m, 30 m, 2 h
JITTER = 0.2  # +-20 %


def backoff_delay(attempt: int, *, rand: Callable[[], float] = random.random) -> float:
    """Seconds to wait after failed attempt number ``attempt`` (1-based)."""
    base = BACKOFF_SECONDS[min(max(attempt, 1), len(BACKOFF_SECONDS)) - 1]
    return base * (1 - JITTER + 2 * JITTER * rand())
