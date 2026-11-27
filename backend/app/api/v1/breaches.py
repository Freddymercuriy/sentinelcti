"""HIBP breach catalogue (docs/API.md "Module 2": ``GET /breaches?q=&limit=``).

Sensitive breaches are left out for callers without ``exposures:read_sensitive`` (a list of identical restricted
placeholders would carry no information); descriptions are sanitized HTML.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.pagination import Limit, escape_like
from app.db import get_session
from app.exposure.schemas import BreachOut
from app.models import Breach
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/breaches", tags=["breaches"])


@router.get("", response_model=list[BreachOut])
async def list_breaches(
    q: str | None = Query(default=None, max_length=100),
    limit: Limit = 50,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("exposures:read")),
) -> list[BreachOut]:
    stmt = select(Breach).order_by(Breach.added_date.desc().nulls_last(), Breach.name).limit(limit)
    if q:
        pattern = f"%{escape_like(q.strip())}%"
        stmt = stmt.where(
            or_(
                Breach.name.ilike(pattern, escape="\\"),
                Breach.title.ilike(pattern, escape="\\"),
                Breach.domain.ilike(pattern, escape="\\"),
            )
        )
    if not principal.has("exposures:read_sensitive"):
        stmt = stmt.where(Breach.is_sensitive.is_(False))
    return [BreachOut.from_model(b) for b in (await session.execute(stmt)).scalars()]
