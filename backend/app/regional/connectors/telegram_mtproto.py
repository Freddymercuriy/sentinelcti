"""``telegram_mtproto`` connector: public channels read with a dedicated account through the guarded Telethon client.

For channels whose web preview is disabled, or when the owner picks it per source. Read only (the request allowlist
in ``app.regional.telegram.allowlist``), no joins: a source configured with a private invite link fails with
``invite_join_not_implemented``. Credentials come from two integrations the runner loads into ``FeedContext.secrets``:
``telegram_mtproto`` (api_id/api_hash) and ``telegram_session`` (the StringSession written by ``make telegram-login``);
either missing fails the run with ``telegram_not_logged_in``.

One run: take the single MTProto client slot (process + advisory lock), resolve the username to a broadcast channel,
read at most 100 messages above the ``min_id`` cursor, disconnect, release the slot, then hand the observations
(built by ``app.regional.telegram.observe``, exactly like ``telegram_web``) to the report sink. A FLOOD_WAIT of at most
60 s is slept through; a longer one fails the run and pauses the source until the wait is over.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager
from typing import Any, ClassVar

from app.feeds.base import Batch, FeedContext, register_connector
from app.regional.telegram.client import (
    API_INTEGRATION,
    MAX_MESSAGES,
    SESSION_INTEGRATION,
    ApiCredentials,
    Sleep,
    TelegramReader,
    TelethonReader,
    mtproto_slot,
    parse_api_credentials,
)
from app.regional.telegram.errors import InviteJoinNotImplemented, TelegramNotLoggedIn
from app.regional.telegram.observe import observation_from_message

ReaderFactory = Callable[..., TelegramReader]


def _default_reader(api: ApiCredentials, session: str, **kwargs: Any) -> TelegramReader:
    return TelethonReader.connect(api, session, **kwargs)


@register_connector
class TelegramMtprotoConnector:
    key: ClassVar[str] = "telegram_mtproto"
    requires_key: ClassVar[bool] = False
    integrations: ClassVar[tuple[str, ...]] = (API_INTEGRATION, SESSION_INTEGRATION)

    def __init__(
        self,
        *,
        reader_factory: ReaderFactory | None = None,
        slot: Callable[[], AbstractAsyncContextManager[None]] | None = None,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._factory = reader_factory or _default_reader
        self._slot = slot or mtproto_slot
        self._sleep = sleep

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        config = ctx.source_config
        if config.get("invite_link"):
            raise InviteJoinNotImplemented("joining channels through invite links is not implemented (BACKLOG)")
        username = str(config.get("username") or "")
        if not username:
            raise TelegramNotLoggedIn("the source has no channel username")  # unreachable: config validated on save
        api = parse_api_credentials(ctx.secrets.get(API_INTEGRATION))
        session = ctx.secrets.get(SESSION_INTEGRATION)
        if not session:
            raise TelegramNotLoggedIn("no Telegram session is stored; run make telegram-login")
        cursor = dict(ctx.cursor or {})
        min_id = int(cursor.get("min_id") or 0)
        async with self._slot():
            reader = self._factory(api, session, source_key=ctx.source_key, sleep=self._sleep)
            try:
                channel = await reader.resolve_channel(username)
                messages = await reader.history(channel, min_id=min_id, limit=MAX_MESSAGES)
            finally:
                await reader.aclose()
        observations = []
        empty = 0
        newest = min_id
        for message in sorted(messages, key=lambda m: int(getattr(m, "id", 0) or 0))[-MAX_MESSAGES:]:
            observation = observation_from_message(username, message)
            if observation is None:
                continue
            newest = max(newest, int(message.id))
            if not observation.text.strip():
                empty += 1
                continue
            observations.append(observation)
        stats = {"empty_posts": empty} if empty else {}
        for name in ("flood_sleeps", "flood_slept_seconds"):
            value = int(getattr(reader, name, 0) or 0)
            if value:
                stats[name] = value
        yield Batch(reports=observations, cursor={"min_id": newest}, fetched=len(messages), stats=stats)
