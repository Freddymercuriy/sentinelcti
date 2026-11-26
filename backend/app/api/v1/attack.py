"""MITRE ATT&CK technique catalogue lookup (docs/API.md, "MITRE ATT&CK"); deprecated/revoked ones are hidden."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.pagination import Limit, escape_like
from app.db import get_session
from app.models import AttackTechnique
from app.security.deps import require
from app.security.rbac import Principal
from app.vulns.schemas import TechniqueOut

router = APIRouter(prefix="/attack", tags=["attack"])


@router.get("/techniques", response_model=list[TechniqueOut])
async def list_techniques(
    q: str | None = Query(default=None, min_length=1, max_length=100, description="Technique id prefix or name"),
    limit: Limit = 50,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("attack:read")),
) -> list[TechniqueOut]:
    stmt = (
        select(AttackTechnique).where(AttackTechnique.deprecated.is_(False)).order_by(AttackTechnique.id).limit(limit)
    )
    if q:
        text = escape_like(q.strip())
        stmt = stmt.where(
            or_(AttackTechnique.id.ilike(f"{text}%", escape="\\"), AttackTechnique.name.ilike(f"%{text}%", escape="\\"))
        )
    rows = (await session.execute(stmt)).scalars()
    return [
        TechniqueOut(id=t.id, name=t.name, tactics=list(t.tactics or []), is_subtechnique=t.is_subtechnique, url=t.url)
        for t in rows
    ]
