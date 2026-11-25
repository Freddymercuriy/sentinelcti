"""Platform users (for assignee pickers). Accounts are provisioned just-in-time at OIDC login."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import User
from app.schemas.foundation import UserOut
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserOut])
async def list_users(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("users:read")),
) -> list[UserOut]:
    rows = (
        await session.execute(select(User).where(User.is_active.is_(True)).order_by(User.display_name, User.id))
    ).scalars()
    return [UserOut.model_validate(u) for u in rows]
