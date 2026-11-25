"""Audit trail API over the append-only, hash-chained ``audit_log`` table.

* ``record()`` writes inside the caller's transaction (rolls back with the action).
* ``record_independent()`` commits on its own session; use it for denials and auth failures that must
  be kept even when the request transaction is rolled back.
* ``verify_chain()`` recomputes every hash in SQL and checks linkage, gaps and the chain head.
"""

from __future__ import annotations

import contextvars
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditChainHead, AuditLog
from app.security.rbac import Principal

GENESIS_HASH = b"\x00" * 32
REDACTED = "[REDACTED]"
_SENSITIVE_EXACT = {
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "auth_key",
    "authorization",
    "cookie",
    "client_secret",
    "private_key",
    "webhook_url",
    "csrf_token",
    "session_id",
}
_SENSITIVE_SUFFIXES = ("_password", "_secret", "_token", "_api_key", "_key_value")


@dataclass(frozen=True)
class RequestContext:
    ip: str | None = None
    user_agent: str | None = None
    request_id: str | None = None


_ctx: contextvars.ContextVar[RequestContext] = contextvars.ContextVar(
    "sentinel_request_ctx",
    default=RequestContext(),  # noqa: B039 - frozen dataclass
)


def current_request_context() -> RequestContext:
    return _ctx.get()


def set_request_context(ctx: RequestContext) -> contextvars.Token[RequestContext]:
    return _ctx.set(ctx)


def reset_request_context(token: contextvars.Token[RequestContext]) -> None:
    _ctx.reset(token)


@contextmanager
def request_context(
    *, ip: str | None = None, user_agent: str | None = None, request_id: str | None = None
) -> Iterator[None]:
    token = _ctx.set(RequestContext(ip=ip, user_agent=(user_agent or "")[:256] or None, request_id=request_id))
    try:
        yield
    finally:
        _ctx.reset(token)


def _is_sensitive(key: str) -> bool:
    k = key.lower()
    return k in _SENSITIVE_EXACT or k.endswith(_SENSITIVE_SUFFIXES)


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: (REDACTED if _is_sensitive(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


async def record(
    session: AsyncSession,
    *,
    action: str,
    outcome: str = "success",
    actor: Principal | None = None,
    actor_type: str | None = None,
    actor_id: str | None = None,
    actor_display: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> int:
    if actor is not None:
        actor_type, actor_id, actor_display = actor.kind, actor.actor_id, actor.display
    ctx = _ctx.get()
    stmt = (
        insert(AuditLog)
        .values(
            actor_type=actor_type or "system",
            actor_id=actor_id,
            actor_display=actor_display,
            action=action,
            target_type=target_type,
            target_id=None if target_id is None else str(target_id),
            outcome=outcome,
            ip=ctx.ip,
            user_agent=ctx.user_agent,
            request_id=ctx.request_id,
            details=redact(details or {}),
        )
        .returning(AuditLog.id)
    )
    return int((await session.execute(stmt)).scalar_one())


async def record_independent(**kwargs: Any) -> int:
    from app.db import get_sessionmaker

    async with get_sessionmaker()() as session:
        audit_id = await record(session, **kwargs)
        await session.commit()
        return audit_id


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    checked: int
    first_broken_id: int | None
    head_id: int
    head_hash: str
    reason: str | None = None


async def verify_chain(session: AsyncSession, *, batch_size: int = 1000) -> VerifyResult:
    head = (await session.execute(select(AuditChainHead).where(AuditChainHead.id == 1))).scalar_one()
    head_hash = bytes(head.last_hash)

    def fail(broken_id: int | None, reason: str, checked: int) -> VerifyResult:
        return VerifyResult(False, checked, broken_id, head.last_id, head_hash.hex(), reason)

    expected_prev, expected_id, checked, last_id = GENESIS_HASH, 1, 0, 0
    query = text(
        "SELECT id, prev_hash, hash, sha256(prev_hash || convert_to(audit_canonical(a), 'UTF8')) AS computed "
        "FROM audit_log a WHERE id > :after ORDER BY id LIMIT :n"
    )
    while True:
        rows = (await session.execute(query, {"after": last_id, "n": batch_size})).all()
        if not rows:
            break
        for row in rows:
            if row.id != expected_id:
                return fail(row.id, "gap in sequence (row deleted?)", checked)
            if bytes(row.prev_hash) != expected_prev:
                return fail(row.id, "prev_hash does not link to previous entry", checked)
            if bytes(row.computed) != bytes(row.hash):
                return fail(row.id, "content does not match stored hash (row modified?)", checked)
            expected_prev, expected_id, checked, last_id = bytes(row.hash), row.id + 1, checked + 1, row.id
    if head.last_id != checked or (checked and head_hash != expected_prev):
        return fail(checked + 1 if head.last_id > checked else None, "chain head mismatch (tail truncated?)", checked)
    return VerifyResult(True, checked, None, head.last_id, head_hash.hex())
