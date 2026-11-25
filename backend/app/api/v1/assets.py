"""Asset inventory (organization-owned assets) with verification and software inventory."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.api.pagination import Cursor, Limit, Page, created_cursor, created_keyset, decode_cursor, escape_like
from app.core import audit
from app.core.canonical import InvalidValue, canonical_asset_value, canonical_cpe_token
from app.db import get_session
from app.models import Asset, AssetSoftware, utcnow
from app.models.foundation import NETWORK_ASSET_TYPES
from app.schemas.foundation import (
    AssetCreate,
    AssetOut,
    AssetType,
    AssetUpdate,
    SoftwareIn,
    SoftwareOut,
    VerifyRequest,
)
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/assets", tags=["assets"])


def _check_monitoring(asset_type: str, verified: bool, hibp: bool, asm: bool, brand: bool) -> None:
    if hibp and not (asset_type == "domain" and verified):
        raise ApiError(422, "verification_required", "HIBP monitoring requires a verified domain asset")
    if asm and not (asset_type in NETWORK_ASSET_TYPES and verified):
        raise ApiError(422, "verification_required", "Attack-surface monitoring requires a verified network asset")
    if brand and not (asset_type in ("domain", "brand") and verified):
        raise ApiError(422, "verification_required", "Brand monitoring requires a verified domain or brand asset")


async def _get(session: AsyncSession, asset_id: uuid.UUID) -> Asset:
    asset = await session.get(Asset, asset_id)
    if asset is None:
        raise ApiError(404, "not_found", "Asset not found")
    return asset


@router.get("", response_model=Page[AssetOut])
async def list_assets(
    type: AssetType | None = None,
    q: str | None = Query(default=None, max_length=100),
    verified: bool | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("assets:read")),
) -> Page[AssetOut]:
    stmt = select(Asset).order_by(Asset.created_at.desc(), Asset.id.desc()).limit(limit + 1)
    if type:
        stmt = stmt.where(Asset.type == type)
    if q:
        pattern = f"%{escape_like(q.lower())}%"
        stmt = stmt.where(or_(Asset.value.ilike(pattern, escape="\\"), Asset.display_name.ilike(pattern, escape="\\")))
    if verified is not None:
        stmt = stmt.where(Asset.verified_at.is_not(None) if verified else Asset.verified_at.is_(None))
    keyset = created_keyset(decode_cursor(cursor), Asset.created_at, Asset.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = list((await session.execute(stmt)).scalars())
    next_cursor = created_cursor(rows[limit - 1].created_at, rows[limit - 1].id) if len(rows) > limit else None
    return Page(items=[AssetOut.from_model(a) for a in rows[:limit]], next_cursor=next_cursor)


@router.post("", status_code=201, response_model=AssetOut)
async def create_asset(
    body: AssetCreate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("assets:write")),
) -> AssetOut:
    try:
        value = canonical_asset_value(body.type, body.value)
    except InvalidValue as exc:
        raise ApiError(422, "invalid_value", str(exc)) from None
    _check_monitoring(body.type, False, body.monitor_hibp, body.monitor_asm, body.monitor_brand)
    if await session.scalar(select(Asset.id).where(Asset.type == body.type, Asset.value == value)):
        raise ApiError(409, "duplicate", "An asset with this type and value already exists")
    asset = Asset(
        type=body.type,
        value=value,
        display_name=body.display_name,
        owner_team=body.owner_team,
        criticality=body.criticality,
        environment=body.environment,
        internet_facing=body.internet_facing,
        tags=body.tags,
    )
    session.add(asset)
    await session.flush()
    await audit.record(
        session,
        action="asset.create",
        actor=principal,
        target_type="asset",
        target_id=str(asset.id),
        details={"type": asset.type, "value": asset.value, "criticality": asset.criticality},
    )
    await session.commit()
    return AssetOut.from_model(asset, software=[])


@router.get("/{asset_id}", response_model=AssetOut)
async def get_asset(
    asset_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("assets:read")),
) -> AssetOut:
    return AssetOut.from_model(await _get(session, asset_id))


@router.patch("/{asset_id}", response_model=AssetOut)
async def update_asset(
    asset_id: uuid.UUID,
    body: AssetUpdate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("assets:write")),
) -> AssetOut:
    asset = await _get(session, asset_id)
    changes = body.model_dump(exclude_unset=True)
    merged = {
        "hibp": changes.get("monitor_hibp", asset.monitor_hibp),
        "asm": changes.get("monitor_asm", asset.monitor_asm),
        "brand": changes.get("monitor_brand", asset.monitor_brand),
    }
    _check_monitoring(asset.type, asset.verified_at is not None, **merged)
    before = {k: getattr(asset, k) for k in changes}
    for key, value in changes.items():
        setattr(asset, key, value)
    await audit.record(
        session,
        action="asset.update",
        actor=principal,
        target_type="asset",
        target_id=str(asset.id),
        details={"changes": {k: {"from": before[k], "to": v} for k, v in changes.items()}},
    )
    await session.commit()
    return AssetOut.from_model(asset)


@router.delete("/{asset_id}", status_code=204, response_class=Response)
async def delete_asset(
    asset_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("assets:write")),
) -> Response:
    asset = await _get(session, asset_id)
    await audit.record(
        session,
        action="asset.delete",
        actor=principal,
        target_type="asset",
        target_id=str(asset.id),
        details={"type": asset.type, "value": asset.value},
    )
    await session.delete(asset)
    await session.commit()
    return Response(status_code=204)


@router.post("/{asset_id}/verify", response_model=AssetOut)
async def verify_asset(
    asset_id: uuid.UUID,
    body: VerifyRequest,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("assets:write")),
) -> AssetOut:
    asset = await _get(session, asset_id)
    asset.verified_at = utcnow()
    asset.verification_method = body.method
    asset.verified_by = principal.user_id
    await audit.record(
        session,
        action="asset.verify",
        actor=principal,
        target_type="asset",
        target_id=str(asset.id),
        details={"method": body.method, "evidence": body.evidence},
    )
    await session.commit()
    return AssetOut.from_model(asset)


@router.post("/{asset_id}/unverify", response_model=AssetOut)
async def unverify_asset(
    asset_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("assets:write")),
) -> AssetOut:
    asset = await _get(session, asset_id)
    asset.verified_at = None
    asset.verification_method = None
    asset.verified_by = None
    asset.monitor_hibp = asset.monitor_asm = asset.monitor_brand = False
    await audit.record(session, action="asset.unverify", actor=principal, target_type="asset", target_id=str(asset.id))
    await session.commit()
    return AssetOut.from_model(asset)


@router.post("/{asset_id}/software", status_code=201, response_model=SoftwareOut)
async def add_software(
    asset_id: uuid.UUID,
    body: SoftwareIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("assets:write")),
) -> SoftwareOut:
    asset = await _get(session, asset_id)
    try:
        vendor, product = canonical_cpe_token(body.vendor), canonical_cpe_token(body.product)
    except InvalidValue as exc:
        raise ApiError(422, "invalid_value", str(exc)) from None
    software = AssetSoftware(asset_id=asset.id, vendor=vendor, product=product, version=body.version, cpe23=body.cpe23)
    session.add(software)
    await session.flush()
    await audit.record(
        session,
        action="asset.software.add",
        actor=principal,
        target_type="asset",
        target_id=str(asset.id),
        details={"vendor": vendor, "product": product, "version": body.version},
    )
    await session.commit()
    return SoftwareOut.model_validate(software)


@router.delete("/{asset_id}/software/{software_id}", status_code=204, response_class=Response)
async def remove_software(
    asset_id: uuid.UUID,
    software_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("assets:write")),
) -> Response:
    software = await session.get(AssetSoftware, software_id)
    if software is None or software.asset_id != asset_id:
        raise ApiError(404, "not_found", "Software entry not found")
    await audit.record(
        session,
        action="asset.software.remove",
        actor=principal,
        target_type="asset",
        target_id=str(asset_id),
        details={"vendor": software.vendor, "product": software.product},
    )
    await session.delete(software)
    await session.commit()
    return Response(status_code=204)
