"""Authentication/authorization dependencies.

Usage in routers::

    @router.get("", dependencies=[Depends(require("iocs:read"))])
    async def list_iocs(...): ...

    @router.post("/{id}/tags")
    async def tag(..., principal: Principal = Depends(require("iocs:write"))): ...

* Browser users: server-side session cookie; unsafe methods additionally need ``X-CSRF-Token`` matching
  the session and an ``Origin``/``Referer`` in ``effective_allowed_origins``.
* Machine clients: ``Authorization: Bearer <access token>`` from a registered service client.
* Denials (403) are written to the audit log on an independent transaction.
"""

from __future__ import annotations

import hmac
import uuid
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

from fastapi import Request

from app.api.errors import ApiError
from app.config import get_settings
from app.core import audit
from app.security.oidc import OIDCError, extract_roles, get_oidc_client
from app.security.rbac import PERMISSIONS, Principal
from app.security.sessions import SessionData, SessionStore

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CSRF_HEADER = "X-CSRF-Token"


def _origin_of(request: Request) -> str | None:
    origin = request.headers.get("origin")
    if origin and origin != "null":
        return origin.rstrip("/")
    referer = request.headers.get("referer")
    if referer:
        parts = urlsplit(referer)
        if parts.scheme and parts.netloc:
            return f"{parts.scheme}://{parts.netloc}"
    return None


def _check_csrf(request: Request, data: SessionData) -> None:
    token = request.headers.get(CSRF_HEADER, "")
    if not token or not hmac.compare_digest(token, data.csrf_token):
        raise ApiError(403, "csrf_failed", "Missing or invalid CSRF token")
    if _origin_of(request) not in get_settings().effective_allowed_origins:
        raise ApiError(403, "csrf_failed", "Request origin is not allowed")


async def resolve_principal(request: Request) -> Principal | None:
    if hasattr(request.state, "principal"):
        return request.state.principal  # type: ignore[no-any-return]
    s = get_settings()
    principal: Principal | None = None
    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        try:
            claims = await get_oidc_client().validate_access_token(auth[7:].strip())
        except OIDCError:
            raise ApiError(401, "invalid_token", "Invalid or expired bearer token") from None
        roles = extract_roles(claims, s.oidc_role_claim, s.oidc_role_map)
        principal = Principal.for_service(
            client_id=str(claims.get("azp") or claims.get("client_id")), subject=str(claims["sub"]), roles=roles
        )
        request.state.auth_method = "bearer"
    else:
        sid = request.cookies.get(s.session_cookie_name)
        data = await SessionStore().get(sid) if sid else None
        if data is not None:
            principal = Principal.for_user(
                user_id=uuid.UUID(data.user_id),
                subject=data.subject,
                display=data.display_name,
                roles=data.roles,
                session_id=sid,
            )
            request.state.auth_method = "session"
            request.state.session_data = data
            if request.method not in SAFE_METHODS:
                _check_csrf(request, data)
    request.state.principal = principal
    return principal


def require(permission: str) -> Callable[[Request], Awaitable[Principal]]:
    if permission not in PERMISSIONS:
        raise ValueError(f"unknown permission {permission!r}")

    async def dependency(request: Request) -> Principal:
        principal = await resolve_principal(request)
        if principal is None:
            raise ApiError(401, "unauthenticated", "Authentication required")
        if not principal.has(permission):
            await audit.record_independent(
                action="authz.denied",
                outcome="denied",
                actor=principal,
                target_type="route",
                target_id=f"{request.method} {request.url.path}",
                details={"permission": permission},
            )
            raise ApiError(403, "forbidden", "You do not have permission to perform this action")
        return principal

    dependency.__sentinel_permission__ = permission  # type: ignore[attr-defined]
    dependency.__name__ = f"require_{permission.replace(':', '_')}"
    return dependency


def authenticated() -> Callable[[Request], Awaitable[Principal]]:
    """Any signed-in principal (used by /api/auth/me and /logout)."""

    async def dependency(request: Request) -> Principal:
        principal = await resolve_principal(request)
        if principal is None:
            raise ApiError(401, "unauthenticated", "Authentication required")
        return principal

    dependency.__sentinel_authenticated__ = True  # type: ignore[attr-defined]
    return dependency


def public() -> Callable[[], Awaitable[None]]:
    async def dependency() -> None:
        return None

    dependency.__sentinel_public__ = True  # type: ignore[attr-defined]
    return dependency


def session_data(request: Request) -> SessionData | None:
    return getattr(request.state, "session_data", None)


def actor_user_id(principal: Principal) -> uuid.UUID | None:
    return principal.user_id


def principal_summary(principal: Principal) -> dict[str, Any]:
    return {"kind": principal.kind, "id": principal.actor_id, "display": principal.display}
