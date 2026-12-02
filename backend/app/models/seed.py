"""Idempotent reference data. Foundation seeds live here; each module may add ``app/<module>/seeds.py``
exposing ``async def apply(conn)`` which is discovered and run after the foundation seeds."""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.core.discovery import import_app_modules
from app.models.ddl import CHAIN_HEAD_SEED

DEFAULT_RETENTION_DAYS = {
    "iocs_expired": 180,
    "feed_runs": 180,
    "exposures_closed": 365,
    "alerts_closed": 395,
    "notifications": 90,
    "reports": 90,
    "processing_records": 1095,
    "audit_log": 2555,
    "event_outbox": 30,
    "regional_items": 180,
    "regional_tombstones": 14,
    "regional_incidents": 365,
    "llm_cache": 30,
    "regional_publications": 730,
    # image analysis (stage 5): quarantined image files (strict: never more than 7 days, see
    # app.regional.media.policy.FILE_TTL_DAYS) and what was derived from them (masked OCR text, vision answer)
    "regional_media_files": 7,
    "regional_media_derived": 180,
}


async def apply_seeds(conn: AsyncConnection) -> None:
    await conn.execute(text(CHAIN_HEAD_SEED))
    for data_class, days in DEFAULT_RETENTION_DAYS.items():
        await conn.execute(
            text(
                "INSERT INTO retention_policies (data_class, retention_days) VALUES (:c, :d) "
                "ON CONFLICT (data_class) DO NOTHING"
            ),
            {"c": data_class, "d": days},
        )
    for module in import_app_modules("seeds"):
        await module.apply(conn)
