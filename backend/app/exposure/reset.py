"""Password-reset providers for exposed accounts and the request/complete reset workflow.

Providers (``POST /exposures/{id}/reset`` -> ``{provider}``):

* ``keycloak``: integration ``keycloak_admin`` (config ``{base_url, realm, client_id}``, secret = the client
  secret of a confidential client with the realm-management ``manage-users`` role). Client-credentials token ->
  ``GET /admin/realms/{realm}/users?email=..&exact=true`` -> ``PUT .../users/{id}/execute-actions-email`` with
  ``["UPDATE_PASSWORD"]`` -> ``POST .../users/{id}/logout``. ``reset_ref`` = the Keycloak user id.
* ``webhook``: integration ``reset_webhook`` (config ``{url}``, secret = HMAC key). POSTs
  ``{exposure_id, email, breach, requested_by, requested_at}`` with ``X-Sentinel-Timestamp`` and
  ``X-Sentinel-Signature: sha256=hex(HMAC_SHA256(key, timestamp + "." + body))`` computed over the exact bytes
  sent. ``reset_ref`` = the response's ``ticket_id`` when present.
  PRIVACY: this is the only place where the full email address leaves the platform. It goes solely to this
  organization-owned endpoint (the org's ITSM/IdP automation, configured by an admin), so the account owner's
  password can be reset; sensitive breaches are sent as ``"restricted"``, never by name.
* ``manual``: no external call (the analyst resets the account out of band).

Destinations are SSRF-validated at send time (https only; private hosts only via
``settings.outbound_allow_private_hosts``) and redirects are never followed. Provider failures raise
``ResetFailed`` (a short ``code``, generic message, no secrets, URLs or emails); the exposure stays ``triaged`` and
an ``exposure.reset_requested`` audit row with outcome ``error`` is written in the caller's session.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.core import crypto, integrations, ssrf
from app.core.http import FetchResult, ResponseTooLarge, fetch, outbound_client, redact_url
from app.exposure import workflow
from app.exposure.service import EMAIL_CONTEXT
from app.models import Exposure, utcnow
from app.security.rbac import Principal

logger = logging.getLogger(__name__)

PROVIDERS = ("keycloak", "webhook", "manual")
RESET_ACTION = "exposure.reset_requested"
RESTRICTED_BREACH = "restricted"
KEYCLOAK_INTEGRATION = "keycloak_admin"
WEBHOOK_INTEGRATION = "reset_webhook"
REALM_RE = re.compile(r"^[A-Za-z0-9._-]{1,255}$")
MAX_REF_LENGTH = 200
WEBHOOK_MAX_BYTES = 64 * 1024


class ResetFailed(Exception):
    """A reset provider could not complete; ``code`` is safe to store and show."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ResetRequest:
    exposure_id: uuid.UUID
    email: str
    breach: str
    requested_by: str
    requested_at: dt.datetime


Provider = Callable[[AsyncSession, ResetRequest], Awaitable[str | None]]


# --------------------------------------------------------------------------- shared plumbing


async def _integration(session: AsyncSession, name: str) -> tuple[dict[str, Any], str]:
    integ = await integrations.get_integration(session, name)
    secret = await integrations.get_secret(session, name)
    if integ is None or not secret:
        raise ResetFailed("not_configured", f"The {name} integration is not configured")
    return dict(integ.config or {}), secret


def _text(config: dict[str, Any], key: str) -> str:
    value = config.get(key)
    return value.strip() if isinstance(value, str) else ""


async def _check_destination(url: str) -> None:
    try:
        await ssrf.validate_url(url)
    except ssrf.UnsafeDestination:
        raise ResetFailed("unsafe_destination", "The reset provider URL is not an allowed destination") from None


async def _send(http: httpx.AsyncClient, method: str, url: str, **kwargs: Any) -> FetchResult:
    """One attempt (reset actions are not idempotent), 2xx required, redirects never followed."""
    try:
        result = await fetch(http, method, url, **kwargs)
    except (httpx.HTTPError, ResponseTooLarge) as exc:
        raise ResetFailed("provider_error", f"Reset provider request failed ({type(exc).__name__})") from None
    if not result.ok:
        logger.warning("reset provider answered %s for %s", result.status_code, redact_url(url))
        raise ResetFailed("provider_error", f"Reset provider answered HTTP {result.status_code}")
    return result


def _json(result: FetchResult) -> Any:
    try:
        return result.json()
    except ValueError:
        return None


# --------------------------------------------------------------------------- providers


def _keycloak_user_id(users: Any, email: str) -> str:
    wanted = email.strip().lower()
    for user in users if isinstance(users, list) else []:
        if not isinstance(user, dict):
            continue
        address, user_id = user.get("email"), user.get("id")
        if isinstance(address, str) and address.strip().lower() == wanted and isinstance(user_id, str) and user_id:
            return user_id[:MAX_REF_LENGTH]
    raise ResetFailed("user_not_found", "No identity-provider account matches the exposed address")


async def keycloak_reset(session: AsyncSession, request: ResetRequest) -> str:
    config, client_secret = await _integration(session, KEYCLOAK_INTEGRATION)
    base_url, realm, client_id = (
        _text(config, "base_url").rstrip("/"),
        _text(config, "realm"),
        _text(config, "client_id"),
    )
    if not base_url or not client_id or not REALM_RE.fullmatch(realm):
        raise ResetFailed("not_configured", "The keycloak_admin integration needs base_url, realm and client_id")
    await _check_destination(base_url)
    realm_path = quote(realm, safe="")
    async with outbound_client() as http:
        token_result = await _send(
            http,
            "POST",
            f"{base_url}/realms/{realm_path}/protocol/openid-connect/token",
            data={"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret},
        )
        payload = _json(token_result)
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token:
            raise ResetFailed("provider_error", "Keycloak did not return an access token")
        auth = {"Authorization": f"Bearer {token}"}
        users_url = f"{base_url}/admin/realms/{realm_path}/users"
        users = await _send(http, "GET", users_url, params={"email": request.email, "exact": "true"}, headers=auth)
        user_id = _keycloak_user_id(_json(users), request.email)
        user_url = f"{users_url}/{quote(user_id, safe='')}"
        await _send(http, "PUT", f"{user_url}/execute-actions-email", json=["UPDATE_PASSWORD"], headers=auth)
        await _send(http, "POST", f"{user_url}/logout", headers=auth)
    return user_id


def webhook_body(request: ResetRequest) -> bytes:
    return json.dumps(
        {
            "exposure_id": str(request.exposure_id),
            "email": request.email,
            "breach": request.breach,
            "requested_by": request.requested_by,
            "requested_at": request.requested_at.isoformat(),
        },
        separators=(",", ":"),
    ).encode()


def sign(key: str, timestamp: str, body: bytes) -> str:
    digest = hmac.new(key.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


async def webhook_reset(session: AsyncSession, request: ResetRequest) -> str | None:
    config, key = await _integration(session, WEBHOOK_INTEGRATION)
    url = _text(config, "url")
    if not url:
        raise ResetFailed("not_configured", "The reset_webhook integration needs a url")
    await _check_destination(url)
    body = webhook_body(request)
    timestamp = str(int(time.time()))
    headers = {
        "Content-Type": "application/json",
        "X-Sentinel-Timestamp": timestamp,
        "X-Sentinel-Signature": sign(key, timestamp, body),
    }
    async with outbound_client() as http:
        result = await _send(http, "POST", url, content=body, headers=headers, max_bytes=WEBHOOK_MAX_BYTES)
    data = _json(result)
    ticket = data.get("ticket_id") if isinstance(data, dict) else None
    if isinstance(ticket, (str, int)) and not isinstance(ticket, bool) and str(ticket):
        return str(ticket)[:MAX_REF_LENGTH]
    return None


async def manual_reset(session: AsyncSession, request: ResetRequest) -> str | None:
    return None


PROVIDER_FUNCTIONS: dict[str, Provider] = {
    "keycloak": keycloak_reset,
    "webhook": webhook_reset,
    "manual": manual_reset,
}


# --------------------------------------------------------------------------- workflow


async def request_reset(
    session: AsyncSession, exposure: Exposure, *, provider: str, actor: Principal, note: str | None = None
) -> Exposure:
    """``triaged`` -> ``reset_requested`` through ``provider``; flushes, the caller commits (also on failure)."""
    if provider not in PROVIDER_FUNCTIONS:
        raise ApiError(422, "validation_error", "Unknown reset provider")
    if exposure.status != "triaged":
        raise ApiError(409, "invalid_transition", "A reset can only be requested for a triaged exposure")
    now = utcnow()
    ref: str | None = None
    if provider != "manual":
        request = ResetRequest(
            exposure_id=exposure.id,
            email=await crypto.decrypt_pii(exposure.email_ciphertext, context=EMAIL_CONTEXT),
            breach=RESTRICTED_BREACH if exposure.sensitive else exposure.breach_name,
            requested_by=actor.display,
            requested_at=now,
        )
        try:
            ref = await PROVIDER_FUNCTIONS[provider](session, request)
        except ResetFailed as exc:
            logger.warning("password reset failed", extra={"provider": provider, "code": exc.code})
            await workflow.record_transition(
                session,
                exposure,
                source=exposure.status,
                target="reset_requested",
                actor=actor,
                note=note,
                outcome="error",
                action=RESET_ACTION,
                extra={"provider": provider, "error": exc.code},
            )
            raise
    exposure.reset_provider = provider
    exposure.reset_ref = ref
    exposure.reset_requested_at = now
    exposure.reset_completed_at = None
    return await workflow.apply(
        session,
        exposure,
        to="reset_requested",
        actor=actor,
        note=note,
        now=now,
        action=RESET_ACTION,
        extra={"provider": provider, "reset_ref": ref},
    )


async def complete_reset(
    session: AsyncSession, exposure: Exposure, *, actor: Principal | None, note: str | None = None
) -> Exposure:
    """``reset_requested`` -> ``reset_completed`` (sets ``reset_completed_at``), audited as a transition."""
    return await workflow.transition(session, exposure, to="reset_completed", actor=actor, note=note)
