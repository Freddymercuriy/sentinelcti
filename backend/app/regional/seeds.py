"""Module 8 reference data: the settings row, verified source candidates and the region dictionary.

Idempotent (``ON CONFLICT DO NOTHING``): rows edited by operators are never overwritten on restart.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection


async def apply(conn: AsyncConnection) -> None:
    await conn.execute(text("INSERT INTO regional_settings (id) VALUES (1) ON CONFLICT DO NOTHING"))
