"""Server-side sessions in Redis.

* Session ids are 256-bit random tokens; Redis keys hold only ``sha256(sid)`` so a Redis dump does not
  yield usable cookies.
* Idle timeout and absolute lifetime are enforced on every read (and mirrored in the key TTL).
* Each session carries its own CSRF token (double-submit via the ``X-CSRF-Token`` header).
* Pending OIDC logins (state -> nonce, PKCE verifier, return path) are single-use with a 10 min TTL.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
import uuid
from dataclasses import asdict, dataclass
from typing import Any

from app.config import Settings, get_settings
from app.core.redis import get_redis

SESSION_PREFIX = "sess:"
USER_INDEX_PREFIX = "sess-user:"
LOGIN_STATE_PREFIX = "oidc-state:"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass
class SessionData:
    user_id: str
    subject: str
    email: str | None
    display_name: str
    roles: list[str]
    mfa: bool
    csrf_token: str
    created_at: float
    last_seen_at: float
    id_token: str | None = None

    def dumps(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def loads(cls, raw: bytes | str) -> SessionData:
        return cls(**json.loads(raw))


class SessionStore:
    def __init__(self, redis: Any = None, settings: Settings | None = None) -> None:
        self._redis = redis
        self._settings = settings

    @property
    def redis(self) -> Any:
        return self._redis or get_redis()

    @property
    def s(self) -> Settings:
        return self._settings or get_settings()

    async def create(
        self,
        *,
        user_id: uuid.UUID,
        subject: str,
        email: str | None,
        display_name: str,
        roles: list[str],
        mfa: bool,
        id_token: str | None = None,
    ) -> tuple[str, SessionData]:
        sid = secrets.token_urlsafe(32)
        now = time.time()
        data = SessionData(
            user_id=str(user_id),
            subject=subject,
            email=email,
            display_name=display_name,
            roles=list(roles),
            mfa=mfa,
            csrf_token=secrets.token_urlsafe(32),
            created_at=now,
            last_seen_at=now,
            id_token=id_token,
        )
        key = SESSION_PREFIX + _digest(sid)
        await self.redis.set(key, data.dumps(), ex=self.s.session_idle_timeout_seconds)
        index = USER_INDEX_PREFIX + str(user_id)
        await self.redis.sadd(index, key)
        await self.redis.expire(index, self.s.session_absolute_timeout_seconds)
        return sid, data

    async def get(self, sid: str, *, touch: bool = True) -> SessionData | None:
        if not sid or len(sid) > 128:
            return None
        key = SESSION_PREFIX + _digest(sid)
        raw = await self.redis.get(key)
        if raw is None:
            return None
        data = SessionData.loads(raw)
        now = time.time()
        age, idle = now - data.created_at, now - data.last_seen_at
        if age > self.s.session_absolute_timeout_seconds or idle > self.s.session_idle_timeout_seconds:
            await self.redis.delete(key)
            return None
        if touch:
            data.last_seen_at = now
            ttl = min(self.s.session_idle_timeout_seconds, self.s.session_absolute_timeout_seconds - age)
            await self.redis.set(key, data.dumps(), ex=max(1, int(ttl)))
        return data

    async def delete(self, sid: str) -> None:
        await self.redis.delete(SESSION_PREFIX + _digest(sid))

    async def delete_all_for_user(self, user_id: uuid.UUID | str) -> int:
        index = USER_INDEX_PREFIX + str(user_id)
        keys = await self.redis.smembers(index)
        if keys:
            await self.redis.delete(*keys)
        await self.redis.delete(index)
        return len(keys)

    async def put_login_state(self, state: str, payload: dict[str, Any], ttl: int = 600) -> None:
        await self.redis.set(LOGIN_STATE_PREFIX + _digest(state), json.dumps(payload), ex=ttl)

    async def pop_login_state(self, state: str) -> dict[str, Any] | None:
        if not state or len(state) > 256:
            return None
        raw = await self.redis.getdel(LOGIN_STATE_PREFIX + _digest(state))
        return json.loads(raw) if raw else None
