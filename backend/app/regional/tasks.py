"""Celery tasks of Module 8. Stage 1 has one, and it is deliberately NOT scheduled:

* ``sentinel.regional.refresh_ip_country``: reload ``ip_country_ranges`` from the RIPE NCC delegated-extended file.
  It only runs when started by hand and ``SENTINEL_REGIONAL_IPCOUNTRY_ENABLED`` is true (the owner clears a legal
  question on the file's terms of use first).
"""

from __future__ import annotations

from typing import Any

# Defined before the Celery app is imported (see app/intel/tasks.py): celery_app collects BEAT_SCHEDULE on import.
BEAT_SCHEDULE: dict[str, dict[str, Any]] = {}

from app.db import get_sessionmaker  # noqa: E402
from app.regional import ipcountry  # noqa: E402
from app.workers.celery_app import celery_app  # noqa: E402
from app.workers.runtime import run_async  # noqa: E402


async def refresh_ip_country_ranges() -> int:
    async with get_sessionmaker()() as session:
        count = await ipcountry.refresh(session)
        await session.commit()
    return count


@celery_app.task(name="sentinel.regional.refresh_ip_country", ignore_result=True)
def refresh_ip_country() -> int:
    return run_async(refresh_ip_country_ranges())
