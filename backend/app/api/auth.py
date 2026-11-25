"""Browser authentication (OIDC authorization code + PKCE, backend-for-frontend).

GET  /api/auth/login?return_to=/path  -> 302 to the IdP
GET  /api/auth/callback               -> validates tokens, enforces MFA + role, sets the session cookie
POST /api/auth/logout                 -> ends the session, returns the IdP end-session URL
GET  /api/auth/me                     -> identity, roles, permissions, CSRF token
"""

from __future__ import annotations

import datetime as dt
import re
import secrets
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.config import get_settings
from app.core import audit
from app.db import get_session
from app.models import User, utcnow
from app.security.deps import authenticated, public, session_data
from app.security.oidc import OIDCError, extract_roles, get_oidc_client, mfa_satisfied, new_pkce
from app.security.rbac import Principal, Role
from app.security.sessions import SessionStore

router = APIRouter(prefix="/api/auth", tags=["auth"])

_SAFE_RETURN = re.compile(r"^/(?![/\\])[\x21-\x7e]*$")


def safe_return_to(value: str | None) -> str:
    if value and len(value) <= 512 and _SAFE_RETURN.match(value) and "\\" not in value:
        return value
    return "/"


def _set_session_cookie(response: RedirectResponse, sid: str) -> None:
    s = get_settings()
    response.set_cookie(
        s.session_cookie_name,
        sid,
        max_age=s.session_absolute_timeout_seconds,
        path="/",
        secure=s.session_cookie_secure,
        httponly=True,
        samesite="lax",
    )


async def _deny(reason: str, status: int, code: str, message: str, **actor: Any) -> ApiError:
    await audit.record_independent(action="auth.login", outcome="denied", details={"reason": reason}, **actor)
    return ApiError(status, code, message)


@router.get("/login", dependencies=[Depends(public())])
async def login(return_to: str | None = None) -> RedirectResponse:
    s = get_settings()
    state, nonce, pkce = secrets.token_urlsafe(32), secrets.token_urlsafe(32), new_pkce()
    await SessionStore().put_login_state(
        state, {"nonce": nonce, "verifier": pkce.verifier, "return_to": safe_return_to(return_to)}
    )
    try:
        url = await get_oidc_client().authorization_url(
            state=state, nonce=nonce, code_challenge=pkce.challenge, redirect_uri=s.callback_url
        )
    except OIDCError:
        raise ApiError(503, "idp_unavailable", "The identity provider is unavailable") from None
    return RedirectResponse(url, status_code=302)


@router.get("/callback", dependencies=[Depends(public())])
async def callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    session: AsyncSession = Depends(get_session),
) -> RedirectResponse:
    s = get_settings()
    store = SessionStore()
    pending = await store.pop_login_state(state) if state else None
    if pending is None:
        raise await _deny("invalid_state", 400, "invalid_state", "Sign-in expired or invalid. Please sign in again.")
    if error or not code:
        raise await _deny("idp_error", 400, "login_failed", "The identity provider did not complete the sign-in.")

    oidc = get_oidc_client()
    try:
        tokens = await oidc.exchange_code(code=code, code_verifier=pending["verifier"], redirect_uri=s.callback_url)
        claims = await oidc.validate_id_token(tokens["id_token"], nonce=pending["nonce"])
    except OIDCError:
        raise await _deny("token_validation", 401, "login_failed", "Sign-in could not be verified.") from None

    subject = str(claims["sub"])
    display = str(claims.get("name") or claims.get("preferred_username") or claims.get("email") or subject)
    actor = {"actor_type": "user", "actor_id": subject, "actor_display": display}
    roles = extract_roles(claims, s.oidc_role_claim, s.oidc_role_map)
    roles.discard(Role.service_reader)  # machine-only role is never granted to interactive users
    mfa = mfa_satisfied(claims, amr_values=s.mfa_amr_values, acr_values=s.mfa_acr_values)
    if s.mfa_required and not mfa:
        raise await _deny("mfa_required", 403, "mfa_required", "Multi-factor authentication is required.", **actor)
    if not roles:
        raise await _deny("no_role", 403, "no_role", "Your account has no SentinelCTI role.", **actor)

    user = await session.scalar(select(User).where(User.issuer == s.oidc_issuer, User.subject == subject))
    if user is not None and not user.is_active:
        raise await _deny("account_disabled", 403, "account_disabled", "This account is disabled.", **actor)
    if user is None:
        user = User(issuer=s.oidc_issuer, subject=subject)
        session.add(user)
    previous_roles = set(user.roles or [])
    user.email = claims.get("email")
    user.display_name = display
    user.roles = sorted(r.value for r in roles)
    user.last_login_at = utcnow()
    await session.flush()

    sid, _ = await store.create(
        user_id=user.id,
        subject=subject,
        email=user.email,
        display_name=display,
        roles=user.roles,
        mfa=mfa,
        id_token=tokens.get("id_token"),
    )
    principal = Principal.for_user(user_id=user.id, subject=subject, display=display, roles=roles, session_id=sid)
    await audit.record(
        session,
        action="auth.login",
        actor=principal,
        target_type="user",
        target_id=str(user.id),
        details={"roles": user.roles, "mfa": mfa, "role_changes": sorted(previous_roles ^ set(user.roles))},
    )
    await session.commit()

    response = RedirectResponse(pending.get("return_to") or "/", status_code=302)
    _set_session_cookie(response, sid)
    return response


@router.post("/logout")
async def logout(request: Request, principal: Principal = Depends(authenticated())) -> JSONResponse:
    s = get_settings()
    data = session_data(request)
    if data is None or principal.session_id is None:
        raise ApiError(400, "no_session", "Bearer-token clients have no session to end")
    await SessionStore().delete(principal.session_id)
    await audit.record_independent(
        action="auth.logout", actor=principal, target_type="user", target_id=str(principal.user_id)
    )
    try:
        url = await get_oidc_client().end_session_url(
            id_token_hint=data.id_token, post_logout_redirect_uri=f"{s.public_base_url}/"
        )
    except OIDCError:
        url = None
    response = JSONResponse({"logout_url": url})
    response.delete_cookie(
        s.session_cookie_name, path="/", secure=s.session_cookie_secure, httponly=True, samesite="lax"
    )
    return response


@router.get("/me")
async def me(request: Request, principal: Principal = Depends(authenticated())) -> dict[str, Any]:
    s = get_settings()
    data = session_data(request)
    expires = (
        dt.datetime.fromtimestamp(data.created_at + s.session_absolute_timeout_seconds, dt.UTC).isoformat()
        if data
        else None
    )
    return {
        "user": {
            "id": str(principal.user_id) if principal.user_id else None,
            "kind": principal.kind,
            "display_name": principal.display,
            "email": data.email if data else None,
        },
        "roles": sorted(r.value for r in principal.roles),
        "permissions": sorted(principal.permissions),
        "csrf_token": data.csrf_token if data else None,
        "session_expires_at": expires,
        "idle_timeout_seconds": s.session_idle_timeout_seconds,
    }
