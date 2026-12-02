"""Notification channels (Slack, email, HMAC webhook, syslog CEF, Splunk HEC).

* Config and secret are validated at save time, SSRF included (``app.outputs.channels``).
* Secrets are write-only: encrypted with ``crypto.encrypt_secret(context=f"channel:{id}")`` (the id is set
  before encrypting) and exposed only as ``has_secret`` + ``secret_fingerprint``. PUT without ``secret`` keeps
  the stored one (it is decrypted to re-validate the new config).
* Every write and every test send is audited; details carry masked recipients and URL origins only.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.core import audit, crypto
from app.db import get_session
from app.models import NotificationChannel
from app.outputs.channels import ChannelConfigError, channel_class
from app.outputs.delivery import channel_context, channel_secret, send_via_channel
from app.outputs.messages import test_message
from app.outputs.sanitize import mask_emails, url_origin
from app.outputs.schemas import ChannelIn, ChannelOut, ChannelTestResult, ChannelUpdate
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/channels", tags=["channels"])


def audit_config(config: dict[str, Any]) -> dict[str, Any]:
    """Config as recorded in the audit log: masked recipients, URL origins only (tokens hide in paths)."""
    out: dict[str, Any] = {}
    for key, value in config.items():
        if key == "recipients" and isinstance(value, list):
            out[key] = [mask_emails(str(v)) for v in value]
        elif key == "url" and isinstance(value, str):
            out[key] = url_origin(value) or "***"
        else:
            out[key] = value
    return out


async def _get(session: AsyncSession, channel_id: uuid.UUID) -> NotificationChannel:
    channel = await session.get(NotificationChannel, channel_id)
    if channel is None:
        raise ApiError(404, "not_found", "Channel not found")
    return channel


async def _validated(channel_type: str, config: dict[str, Any], secret: str | None) -> dict[str, Any]:
    try:
        return await channel_class(channel_type).validate_config(config, secret)
    except ChannelConfigError as exc:
        details = [{**d, "loc": ["body", *d["loc"]]} for d in exc.details or []] or [
            {"loc": ["body"], "msg": str(exc), "type": "value_error"}
        ]
        raise ApiError(422, "validation_error", str(exc), details=details) from None


async def _check_name(session: AsyncSession, name: str, channel_id: uuid.UUID | None = None) -> None:
    stmt = select(NotificationChannel.id).where(NotificationChannel.name == name)
    if channel_id is not None:
        stmt = stmt.where(NotificationChannel.id != channel_id)
    if await session.scalar(stmt):
        raise ApiError(409, "conflict", "A channel with this name already exists")


async def _store_secret(channel: NotificationChannel, secret: str | None) -> None:
    if secret:
        channel.secret_ciphertext = await crypto.encrypt_secret(secret, context=channel_context(channel.id))
        channel.secret_fingerprint = crypto.secret_fingerprint(secret)
    else:
        channel.secret_ciphertext = channel.secret_fingerprint = None


@router.get("", response_model=list[ChannelOut])
async def list_channels(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("channels:read")),
) -> list[ChannelOut]:
    rows = (await session.execute(select(NotificationChannel).order_by(NotificationChannel.name))).scalars()
    return [ChannelOut.from_model(c) for c in rows]


@router.post("", status_code=201, response_model=ChannelOut)
async def create_channel(
    body: ChannelIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("channels:write")),
) -> ChannelOut:
    await _check_name(session, body.name)
    config = await _validated(body.type, body.config, body.secret)
    channel = NotificationChannel(
        id=uuid.uuid4(),  # set before encrypting: the ciphertext is bound to channel:{id}
        type=body.type,
        name=body.name,
        enabled=body.enabled,
        min_severity=body.min_severity,
        config=config,
        created_by=principal.user_id,
    )
    await _store_secret(channel, body.secret)
    session.add(channel)
    await session.flush()
    await audit.record(
        session,
        action="channel.create",
        actor=principal,
        target_type="channel",
        target_id=str(channel.id),
        details={
            "type": channel.type,
            "name": channel.name,
            "enabled": channel.enabled,
            "min_severity": channel.min_severity,
            "config": audit_config(config),
            "has_secret": bool(body.secret),
        },
    )
    await session.commit()
    return ChannelOut.from_model(channel)


@router.put("/{channel_id}", response_model=ChannelOut)
async def update_channel(
    channel_id: uuid.UUID,
    body: ChannelUpdate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("channels:write")),
) -> ChannelOut:
    channel = await _get(session, channel_id)
    await _check_name(session, body.name, channel.id)
    new_type = body.type or channel.type
    if body.secret is not None:
        secret, secret_changed = body.secret, True
    elif not channel_class(new_type).accepts_secret:
        secret, secret_changed = None, channel.secret_ciphertext is not None
    else:
        try:
            secret, secret_changed = await channel_secret(channel), False
        except crypto.CryptoError:
            raise ApiError(
                422, "validation_error", "The stored secret cannot be decrypted; provide a new secret"
            ) from None
    config = await _validated(new_type, body.config, secret)
    before = {
        "type": channel.type,
        "name": channel.name,
        "enabled": channel.enabled,
        "min_severity": channel.min_severity,
    }
    after = {"type": new_type, "name": body.name, "enabled": body.enabled, "min_severity": body.min_severity}
    channel.type, channel.name, channel.enabled, channel.min_severity = (
        new_type,
        body.name,
        body.enabled,
        body.min_severity,
    )
    config_changed = config != channel.config
    channel.config = config
    if secret_changed:
        await _store_secret(channel, secret)
    await audit.record(
        session,
        action="channel.update",
        actor=principal,
        target_type="channel",
        target_id=str(channel.id),
        details={
            "changes": {k: {"from": before[k], "to": v} for k, v in after.items() if before[k] != v},
            "config_changed": config_changed,
            "config": audit_config(config),
            "secret_changed": secret_changed,
        },
    )
    await session.commit()
    await session.refresh(channel)
    return ChannelOut.from_model(channel)


@router.delete("/{channel_id}", status_code=204, response_class=Response)
async def delete_channel(
    channel_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("channels:write")),
) -> Response:
    channel = await _get(session, channel_id)
    await audit.record(
        session,
        action="channel.delete",
        actor=principal,
        target_type="channel",
        target_id=str(channel.id),
        details={"type": channel.type, "name": channel.name},
    )
    await session.delete(channel)
    await session.commit()
    return Response(status_code=204)


@router.post("/{channel_id}/test", response_model=ChannelTestResult, response_model_exclude_none=True)
async def test_channel(
    channel_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("channels:write")),
) -> ChannelTestResult:
    channel = await _get(session, channel_id)
    outcome = await send_via_channel(channel, test_message(channel.name), test=True)
    await audit.record(
        session,
        action="channel.test",
        outcome="success" if outcome.ok else "error",
        actor=principal,
        target_type="channel",
        target_id=str(channel.id),
        details={"type": channel.type, "ok": outcome.ok, "error": outcome.error},
    )
    await session.commit()
    return ChannelTestResult(ok=outcome.ok, error=outcome.error)
