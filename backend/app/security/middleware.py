"""Pure-ASGI middleware (safe for streaming/SSE responses).

Order (outermost first): SecurityHeaders -> RequestContext (+ last-resort 500) -> RateLimit -> RequestBodyLimit -> app.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import time
import uuid
from http.cookies import SimpleCookie

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.errors import error_body
from app.config import Settings, get_settings
from app.core.audit import RequestContext, reset_request_context, set_request_context
from app.core.redis import get_redis

logger = logging.getLogger(__name__)

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def client_ip(scope: Scope, headers: Headers, settings: Settings) -> str | None:
    if settings.trusted_proxy_hops > 0:
        chain = [p.strip() for p in headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(chain) >= settings.trusted_proxy_hops:
            ip = _valid_ip(chain[-settings.trusted_proxy_hops])
            if ip:
                return ip
    client = scope.get("client")
    return _valid_ip(client[0]) if client else None


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        request_id = headers.get("x-request-id", "")
        if not _REQUEST_ID_RE.match(request_id):
            request_id = uuid.uuid4().hex
        token = set_request_context(
            RequestContext(
                ip=client_ip(scope, headers, get_settings()),
                user_agent=(headers.get("user-agent") or "")[:256] or None,
                request_id=request_id,
            )
        )

        started = False

        async def send_with_id(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                MutableHeaders(scope=message)["X-Request-ID"] = request_id
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        except Exception:
            # Last-resort handler *inside* the request context so the 500 carries the request id and
            # (being inside SecurityHeadersMiddleware) the security headers. Never leaks details.
            logger.exception("unhandled error", extra={"path": scope.get("path")})
            if started:
                raise
            body = json.dumps(error_body("internal_error", "An internal error occurred")).encode()
            await send_with_id(
                {
                    "type": "http.response.start",
                    "status": 500,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
                }
            )
            await send_with_id({"type": "http.response.body", "body": body})
        finally:
            reset_request_context(token)


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope["path"]
        https = get_settings().public_base_url.startswith("https://")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                h = MutableHeaders(scope=message)
                h["X-Content-Type-Options"] = "nosniff"
                h["Referrer-Policy"] = "no-referrer"
                h["X-Frame-Options"] = "DENY"
                h["Cross-Origin-Opener-Policy"] = "same-origin"
                h["Cross-Origin-Resource-Policy"] = "same-origin"
                h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
                if not path.startswith("/api/docs"):
                    h["Content-Security-Policy"] = API_CSP
                if "cache-control" not in h:
                    h["Cache-Control"] = "no-store"
                if https:
                    h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _bucket(path: str, method: str, s: Settings) -> tuple[str, int]:
    if path.startswith(("/api/auth/login", "/api/auth/callback")):
        return "login", s.rate_limit_login_per_minute
    if "/export" in path or path.endswith("/download"):
        return "export", s.rate_limit_export_per_minute
    if method not in ("GET", "HEAD", "OPTIONS"):
        return "write", s.rate_limit_write_per_minute
    return "read", s.rate_limit_read_per_minute


def _subject(bucket: str, scope: Scope, headers: Headers, s: Settings) -> str:
    ip = client_ip(scope, headers, s) or "unknown"
    if bucket == "login":
        return f"ip:{ip}"
    cookie_header = headers.get("cookie")
    if cookie_header:
        jar: SimpleCookie = SimpleCookie()
        try:
            jar.load(cookie_header)
        except Exception:  # malformed cookie header: fall back to IP
            jar = SimpleCookie()
        morsel = jar.get(s.session_cookie_name)
        if morsel is not None and morsel.value:
            return "s:" + hashlib.sha256(morsel.value.encode()).hexdigest()[:32]
    auth = headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        return "b:" + hashlib.sha256(auth.encode()).hexdigest()[:32]
    return f"ip:{ip}"


class RateLimitMiddleware:
    """Fixed one-minute windows per (bucket, subject) in Redis. Fails open if Redis is unavailable."""

    EXEMPT_PREFIXES = ("/api/health",)

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        s = get_settings()
        path: str = scope["path"]
        if not s.rate_limit_enabled or not path.startswith("/api") or path.startswith(self.EXEMPT_PREFIXES):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        bucket, limit = _bucket(path, scope["method"], s)
        now = time.time()
        key = f"rl:{bucket}:{_subject(bucket, scope, headers, s)}:{int(now // 60)}"
        try:
            redis = get_redis()
            count = int(await redis.incr(key))
            if count == 1:
                await redis.expire(key, 70)
        except Exception:
            logger.warning("rate limiter unavailable; allowing request", exc_info=True)
            count = 0
        if count > limit:
            retry_after = max(1, 60 - int(now % 60))
            body = json.dumps(error_body("rate_limited", "Too many requests, slow down")).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"retry-after", str(retry_after).encode()),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)
