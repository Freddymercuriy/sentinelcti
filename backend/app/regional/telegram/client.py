"""The guarded Telethon client, its credentials, the one-client lock and the read-only channel reader.

* ``GuardedTelegramClient``: a ``TelegramClient`` whose single request path (``_call``, behind ``client(request)``)
  checks every request against ``allowlist`` first. Updates are off (``receive_updates=False``), Telethon never
  sleeps on FLOOD_WAIT by itself (``flood_sleep_threshold=0``; ``TelethonReader`` decides) and ``get_me`` is a no-op:
  on connect Telethon would otherwise call GetMe and then GetState/GetDifference to build an update state we do not
  need. The login command asks for the account itself with an explicit ``GetUsersRequest([InputUserSelf()])``.
* ``ApiCredentials``: api_id/api_hash, stored as one JSON secret in integration ``telegram_mtproto``.
* ``mtproto_slot``: at most one MTProto client per process (an asyncio lock) and across workers (a PostgreSQL
  session-level advisory lock on a dedicated AUTOCOMMIT connection, like the feed source lock).
* ``TelethonReader``: resolves a public username to a broadcast channel and reads its history above ``min_id``
  (at most 100 messages, Telegram's page size). FLOOD_WAIT of at most 60 s is slept through; a longer one raises
  ``TelegramFloodWait``. Every flood wait is recorded (seconds and time only) for ``GET /regional/telegram/status``.

Nothing here logs or formats the api_hash, the session string, a phone number or a login code.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import logging
import re
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Protocol

from sqlalchemy import text
from telethon import TelegramClient, errors
from telethon.sessions import StringSession
from telethon.tl.functions.contacts import ResolveUsernameRequest
from telethon.tl.functions.messages import GetHistoryRequest
from telethon.tl.types import Channel, InputPeerChannel, Message, PeerChannel

from app.core.redis import get_redis
from app.db import get_engine
from app.regional.telegram.allowlist import check_request
from app.regional.telegram.errors import (
    TelegramBusy,
    TelegramChannelUnavailable,
    TelegramFloodWait,
    TelegramNotLoggedIn,
)

logger = logging.getLogger(__name__)

API_INTEGRATION = "telegram_mtproto"
SESSION_INTEGRATION = "telegram_session"
MAX_MESSAGES = 100  # per run and channel (also Telegram's maximum page size for messages.getHistory)
MAX_FLOOD_SLEEP = 60  # seconds; a longer FLOOD_WAIT fails the run and pauses the source
MAX_FLOOD_SLEEPS = 3  # per reader
FLOOD_KEY = "sentinel:telegram:last_flood_wait"
FLOOD_TTL = 30 * 86400
LOCK_NAMESPACE = b"sentinel:telegram-mtproto"
LOCK_WAIT_SECONDS = 600.0
DEVICE_MODEL = "SentinelCTI reader"
_API_ID = re.compile(r"^[0-9]{1,12}$")
_API_HASH = re.compile(r"^[A-Za-z0-9]{8,128}$")

Sleep = Callable[[float], Awaitable[Any]]


# --------------------------------------------------------------------------- credentials


@dataclass(frozen=True)
class ApiCredentials:
    api_id: int
    api_hash: str = field(repr=False)


def encode_api_credentials(api_id: str, api_hash: str) -> str:
    """The ``telegram_mtproto`` secret; raises ``ValueError`` (without the values) when a part is malformed."""
    api_id, api_hash = api_id.strip(), api_hash.strip()
    if not _API_ID.match(api_id):
        raise ValueError("TELEGRAM_API_ID must be the numeric api_id from my.telegram.org")
    if not _API_HASH.match(api_hash):
        raise ValueError("TELEGRAM_API_HASH must be the api_hash from my.telegram.org")
    return json.dumps({"api_id": int(api_id), "api_hash": api_hash}, sort_keys=True)


def parse_api_credentials(secret: str | None) -> ApiCredentials:
    if not secret:
        raise TelegramNotLoggedIn("Telegram API credentials are not stored (TELEGRAM_API_ID/HASH, make load-secrets)")
    try:
        data = json.loads(secret)
        api_id, api_hash = str(data["api_id"]), str(data["api_hash"])
    except (ValueError, TypeError, KeyError):
        raise TelegramNotLoggedIn("the stored Telegram API credentials are malformed") from None
    if not _API_ID.match(api_id) or not _API_HASH.match(api_hash):
        raise TelegramNotLoggedIn("the stored Telegram API credentials are malformed")
    return ApiCredentials(int(api_id), api_hash)


# --------------------------------------------------------------------------- the guarded client


class GuardedTelegramClient(TelegramClient):
    """A Telethon client that refuses every request outside the allowlist of its ``mode`` (``read`` or ``login``)."""

    def __init__(self, session: str | StringSession, api: ApiCredentials, *, mode: str, **kwargs: Any) -> None:
        if not isinstance(session, StringSession):
            session = StringSession(session)
        options: dict[str, Any] = {
            "receive_updates": False,
            "catch_up": False,
            "flood_sleep_threshold": 0,
            "device_model": DEVICE_MODEL,
            "request_retries": 2,
        }
        options.update(kwargs)
        super().__init__(session, api.api_id, api.api_hash, **options)
        self._guard_mode = mode

    async def _call(self, sender: Any, request: Any, ordered: bool = False, flood_sleep_threshold: Any = None) -> Any:
        check_request(request, self._guard_mode)  # before anything is serialized or sent
        return await super()._call(sender, request, ordered=ordered, flood_sleep_threshold=0)

    async def get_me(self, input_peer: bool = False) -> None:
        """No-op: see the module docstring (connect() would otherwise ask for GetMe + GetState/GetDifference)."""
        return None


# --------------------------------------------------------------------------- one client at a time


def _lock_key() -> int:
    return int.from_bytes(hashlib.sha256(LOCK_NAMESPACE).digest()[:8], "big", signed=True)


_LOCAL: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = weakref.WeakKeyDictionary()


def _local_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _LOCAL.get(loop)
    if lock is None:
        lock = _LOCAL[loop] = asyncio.Lock()
    return lock


@asynccontextmanager
async def mtproto_slot(
    *, wait: float = LOCK_WAIT_SECONDS, poll: float = 1.0, sleep: Sleep = asyncio.sleep
) -> AsyncIterator[None]:
    """Hold the only MTProto client slot (process + database); raises ``TelegramBusy`` after ``wait`` seconds."""
    local = _local_lock()
    try:
        await asyncio.wait_for(local.acquire(), timeout=max(wait, 0.001))
    except TimeoutError:
        raise TelegramBusy("another Telegram client is running in this process") from None
    try:
        params = {"key": _lock_key()}
        conn = await get_engine().connect()
        acquired = False
        try:
            await conn.execution_options(isolation_level="AUTOCOMMIT")
            waited = 0.0
            while not (
                acquired := bool(await conn.scalar(text("SELECT pg_try_advisory_lock(CAST(:key AS bigint))"), params))
            ):
                if waited >= wait:
                    raise TelegramBusy("another Telegram client is running")
                await sleep(poll)
                waited += poll
            yield
        finally:
            try:
                if acquired:
                    await conn.execute(text("SELECT pg_advisory_unlock(CAST(:key AS bigint))"), params)
            except Exception:
                logger.warning("could not release the Telegram client lock; discarding the connection")
                await conn.invalidate()
            finally:
                await conn.close()
    finally:
        local.release()


# --------------------------------------------------------------------------- flood waits


async def record_flood_wait(seconds: int, source_key: str | None, *, redis: Any = None) -> None:
    """Remember the last FLOOD_WAIT (seconds, time, source key) for the status endpoint; best effort."""
    try:
        client = redis or get_redis()
        payload = {"seconds": int(seconds), "at": dt.datetime.now(dt.UTC).isoformat(), "source_key": source_key}
        await client.set(FLOOD_KEY, json.dumps(payload), ex=FLOOD_TTL)
    except Exception:
        logger.warning("could not record the Telegram flood wait")


async def last_flood_wait(*, redis: Any = None) -> dict[str, Any] | None:
    try:
        raw = await (redis or get_redis()).get(FLOOD_KEY)
    except Exception:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


# --------------------------------------------------------------------------- the reader


@dataclass(frozen=True)
class ResolvedChannel:
    username: str
    channel_id: int
    access_hash: int = field(repr=False)

    def input_peer(self) -> InputPeerChannel:
        return InputPeerChannel(self.channel_id, self.access_hash)


class TelegramReader(Protocol):
    async def resolve_channel(self, username: str) -> ResolvedChannel: ...

    async def history(self, channel: ResolvedChannel, *, min_id: int, limit: int) -> list[Any]: ...

    async def aclose(self) -> None: ...


_LOGGED_OUT = (errors.UnauthorizedError, errors.AuthKeyError)
_UNAVAILABLE = (
    errors.UsernameNotOccupiedError,
    errors.UsernameInvalidError,
    errors.ChannelPrivateError,
    errors.ChannelInvalidError,
)


class TelethonReader:
    """Read-only access to public channels through a ``GuardedTelegramClient`` in ``read`` mode."""

    def __init__(
        self,
        client: Any,
        *,
        source_key: str | None = None,
        sleep: Sleep = asyncio.sleep,
        redis: Any = None,
    ) -> None:
        self.client = client
        self.source_key = source_key
        self.sleep = sleep
        self.redis = redis
        self.flood_sleeps = 0
        self.flood_slept_seconds = 0

    @classmethod
    def connect(cls, api: ApiCredentials, session: str, **kwargs: Any) -> TelethonReader:
        return cls(GuardedTelegramClient(session, api, mode="read"), **kwargs)

    async def _invoke(self, request: Any) -> Any:
        if not self.client.is_connected():
            await self.client.connect()
        while True:
            try:
                return await self.client(request)
            except errors.FloodWaitError as exc:
                seconds = int(exc.seconds)
                await record_flood_wait(seconds, self.source_key, redis=self.redis)
                if seconds > MAX_FLOOD_SLEEP or self.flood_sleeps >= MAX_FLOOD_SLEEPS:
                    raise TelegramFloodWait(seconds) from None
                self.flood_sleeps += 1
                self.flood_slept_seconds += seconds
                await self.sleep(seconds)
            except _LOGGED_OUT:
                raise TelegramNotLoggedIn(
                    "the stored Telegram session is no longer valid; run make telegram-login"
                ) from None
            except _UNAVAILABLE as exc:
                raise TelegramChannelUnavailable(type(exc).__name__) from None

    async def resolve_channel(self, username: str) -> ResolvedChannel:
        resolved = await self._invoke(ResolveUsernameRequest(username))
        peer = getattr(resolved, "peer", None)
        if not isinstance(peer, PeerChannel):
            raise TelegramChannelUnavailable("the username is not a channel")
        for chat in getattr(resolved, "chats", ()) or ():
            if isinstance(chat, Channel) and chat.id == peer.channel_id:
                if not chat.broadcast or chat.megagroup:
                    # groups carry posts by individuals: never read them
                    raise TelegramChannelUnavailable("the username is a group, not a broadcast channel")
                if chat.access_hash is None:
                    raise TelegramChannelUnavailable("the channel cannot be read")
                return ResolvedChannel(username, chat.id, chat.access_hash)
        raise TelegramChannelUnavailable("the channel was not returned")

    async def history(self, channel: ResolvedChannel, *, min_id: int, limit: int = MAX_MESSAGES) -> list[Any]:
        request = GetHistoryRequest(
            peer=channel.input_peer(),
            offset_id=0,
            offset_date=None,
            add_offset=0,
            limit=max(1, min(limit, MAX_MESSAGES)),
            max_id=0,
            min_id=max(0, int(min_id)),
            hash=0,
        )
        result = await self._invoke(request)
        return [m for m in getattr(result, "messages", ()) or () if isinstance(m, Message) and m.id > min_id]

    async def aclose(self) -> None:
        try:
            await self.client.disconnect()
        except Exception:
            logger.warning("Telegram client did not disconnect cleanly")
