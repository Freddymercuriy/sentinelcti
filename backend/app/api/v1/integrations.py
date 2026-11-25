"""Integration credentials (admin only). Secrets are write-only and encrypted at rest."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Path, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.core import audit
from app.core import integrations as svc
from app.db import get_session
from app.models import Integration
from app.schemas.foundation import IntegrationOut, IntegrationUpsert
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/integrations", tags=["integrations"])

IntegrationName = Path(pattern=r"^[a-z0-9][a-z0-9_-]{1,62}$")


@router.get("", response_model=list[IntegrationOut])
async def list_integrations(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("integrations:read")),
) -> list[IntegrationOut]:
    rows = (await session.execute(select(Integration).order_by(Integration.name))).scalars()
    return [IntegrationOut.from_model(i) for i in rows]


@router.put("/{name}", response_model=IntegrationOut)
async def upsert_integration(
    body: IntegrationUpsert,
    name: str = IntegrationName,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("integrations:write")),
) -> IntegrationOut:
    integ = await svc.get_integration(session, name)
    created = integ is None
    if integ is None:
        integ = Integration(kind=body.kind, name=name, config=body.config or {}, enabled=True)
        session.add(integ)
    elif integ.kind != body.kind:
        raise ApiError(409, "kind_mismatch", "An integration with this name exists with a different kind")
    if body.config is not None:
        integ.config = body.config
    if body.enabled is not None:
        integ.enabled = body.enabled
    if body.secret:
        await svc.set_secret(integ, body.secret)
    elif body.clear_secret:
        svc.clear_secret(integ)
    await session.flush()
    await audit.record(
        session,
        action="integration.update",
        actor=principal,
        target_type="integration",
        target_id=name,
        details={
            "kind": integ.kind,
            "created": created,
            "enabled": integ.enabled,
            "secret_changed": bool(body.secret),
            "secret_cleared": bool(body.clear_secret and not body.secret),
            "config_keys": sorted((integ.config or {}).keys()),
        },
    )
    await session.commit()
    return IntegrationOut.from_model(integ)


@router.delete("/{name}", status_code=204, response_class=Response)
async def delete_integration(
    name: str = IntegrationName,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("integrations:write")),
) -> Response:
    integ = await svc.get_integration(session, name)
    if integ is None:
        raise ApiError(404, "not_found", "Integration not found")
    await audit.record(
        session,
        action="integration.delete",
        actor=principal,
        target_type="integration",
        target_id=name,
        details={"kind": integ.kind},
    )
    await session.delete(integ)
    await session.commit()
    return Response(status_code=204)
