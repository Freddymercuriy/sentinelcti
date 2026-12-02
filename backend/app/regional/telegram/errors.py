"""Telegram reader errors. Each carries a stable ``code``; messages never contain secrets, phone numbers or text."""

from __future__ import annotations


class TelegramError(Exception):
    code = "telegram_error"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(f"{self.code}: {message}" if message else self.code)


class TelegramNotLoggedIn(TelegramError):
    """API credentials (``telegram_mtproto``) or the session (``telegram_session``) are missing or no longer valid."""

    code = "telegram_not_logged_in"


class InviteJoinNotImplemented(TelegramError):
    """The source points at a private invite link: joining is deliberately not implemented (owner approval per
    channel, BACKLOG)."""

    code = "invite_join_not_implemented"


class TelegramChannelUnavailable(TelegramError):
    """The username does not resolve to a public broadcast channel (unknown, private, a group or a user)."""

    code = "telegram_channel_unavailable"


class TelegramFloodWait(TelegramError):
    """Telegram asked for a wait longer than we are willing to sleep: the run fails and the source is not scheduled
    again before ``retry_after_seconds`` (the runner sets ``feed_sources.next_run_at``)."""

    code = "telegram_flood_wait"

    def __init__(self, seconds: int) -> None:
        self.retry_after_seconds = int(seconds)
        super().__init__(f"Telegram asked to wait {self.retry_after_seconds} s; the source is paused until then")


class ForbiddenTelegramMethod(TelegramError):
    """A request that is not on the read-only allowlist was about to be sent; nothing was sent."""

    code = "forbidden_telegram_method"

    def __init__(self, request_name: str) -> None:
        self.request_name = request_name
        super().__init__(f"{request_name} is not on the read-only allowlist")


class TelegramBusy(TelegramError):
    """Another MTProto client holds the process/database lock for longer than we wait."""

    code = "telegram_client_busy"
