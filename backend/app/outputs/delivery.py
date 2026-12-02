"""Notification delivery (docs/ARCHITECTURE.md §3.3 step 4).

``deliver(notification_id)``: one attempt for one notification.
* The row is locked ``FOR UPDATE SKIP LOCKED`` for the whole attempt, so a concurrent worker skips it; after
  taking the lock the status and due time are re-checked (``sent``/``dead``/``failed`` and not-yet-due retries
  are left alone), so redelivered tasks and overlapping sweeps never send twice.
* The channel secret is decrypted with ``context=f"channel:{channel.id}"`` (plaintext only in memory).
* ``attempts += 1``; success -> ``sent`` + ``sent_at``; failure -> ``retrying`` with ``next_attempt_at`` from
  the jittered backoff (30 s, 2 m, 8 m, 30 m, 2 h) and a sanitized ``last_error``; the 6th failure -> ``dead``.
  A channel disabled after the alert fired -> ``failed`` (no retries).

``sweep()``: the primary path (beat, every 30 s). Picks a bounded batch of ``pending`` and due ``retrying`` ids
(``SKIP LOCKED`` skips rows being delivered right now) and runs ``deliver`` for each.
"""

from __future__ import annotations

import datetime as dt
import logging
import random
import uuid
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import ColumnElement, and_, or_, select

from app.core import crypto
from app.db import get_sessionmaker
from app.models import Alert, Asset, Notification, NotificationChannel, utcnow
from app.outputs.channels import build_channel
from app.outputs.messages import Message, alert_message
from app.outputs.sanitize import sanitize_error

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 6
BACKOFF_SECONDS = (30, 120, 480, 1800, 7200)  # 30 s, 2 m, 8 m, 30 m, 2 h
JITTER = 0.2  # +-20 %
SWEEP_BATCH = 50
FINAL_STATUSES = ("sent", "dead", "failed")


def backoff_delay(attempt: int, *, rand: Callable[[], float] = random.random) -> float:
    """Seconds to wait after failed attempt number ``attempt`` (1-based)."""
    base = BACKOFF_SECONDS[min(max(attempt, 1), len(BACKOFF_SECONDS)) - 1]
    return base * (1 - JITTER + 2 * JITTER * rand())


@dataclass(frozen=True)
class SendOutcome:
    ok: bool
    error: str | None = None


def channel_context(channel_id: uuid.UUID | str) -> str:
    return f"channel:{channel_id}"


async def channel_secret(channel: NotificationChannel) -> str | None:
    if not channel.secret_ciphertext:
        return None
    return await crypto.decrypt_secret(channel.secret_ciphertext, context=channel_context(channel.id))


async def send_via_channel(channel: NotificationChannel, message: Message, *, test: bool = False) -> SendOutcome:
    """Decrypt the secret, build the channel and send (``test``: the channel test, which may check the destination
    first). Never raises: errors come back sanitized."""
    secret: str | None = None
    try:
        secret = await channel_secret(channel)
        built = build_channel(channel.type, channel.config, secret)
        await (built.send_test(message) if test else built.send(message))
    except Exception as exc:
        return SendOutcome(False, sanitize_error(exc, secrets=[secret, str(channel.config.get("url") or "")]))
    return SendOutcome(True)


def due_clause(now: dt.datetime) -> ColumnElement[bool]:
    return and_(
        Notification.status.in_(("pending", "retrying")),
        or_(Notification.next_attempt_at.is_(None), Notification.next_attempt_at <= now),
    )


async def deliver(notification_id: uuid.UUID | str, *, now: dt.datetime | None = None) -> str | None:
    """One delivery attempt; returns the resulting status (``None``: unknown id or locked by another worker)."""
    status, _ = await _attempt(uuid.UUID(str(notification_id)), now)
    return status


async def _attempt(nid: uuid.UUID, now: dt.datetime | None) -> tuple[str | None, bool]:
    """``(status, attempted)``: ``attempted`` is False when the row was skipped (final, not due, locked)."""
    async with get_sessionmaker()() as session:
        notification = await session.scalar(
            select(Notification).where(Notification.id == nid).with_for_update(skip_locked=True)
        )
        if notification is None:
            return None, False
        now = now or utcnow()
        if notification.status in FINAL_STATUSES:
            return notification.status, False
        if notification.next_attempt_at is not None and notification.next_attempt_at > now:
            return notification.status, False
        channel = await session.get(NotificationChannel, notification.channel_id)
        alert = await session.get(Alert, notification.alert_id)
        if channel is None or alert is None:  # pragma: no cover - rows cascade with their parents
            return None, False
        notification.attempts += 1
        if not channel.enabled:
            notification.status, notification.last_error, notification.next_attempt_at = (
                "failed",
                "channel is disabled",
                None,
            )
            await session.commit()
            return "failed", True
        asset_value = (
            await session.scalar(select(Asset.value).where(Asset.id == alert.asset_id)) if alert.asset_id else None
        )
        outcome = await send_via_channel(channel, alert_message(alert, asset_value))
        if outcome.ok:
            notification.status, notification.sent_at = "sent", now
            notification.last_error = notification.next_attempt_at = None
        elif notification.attempts >= MAX_ATTEMPTS:
            notification.status, notification.last_error, notification.next_attempt_at = "dead", outcome.error, None
        else:
            notification.status, notification.last_error = "retrying", outcome.error
            notification.next_attempt_at = now + dt.timedelta(seconds=backoff_delay(notification.attempts))
        status = notification.status
        log = logger.info if outcome.ok else logger.warning
        log(
            "notification delivery",
            extra={
                "notification_id": str(nid),
                "channel_type": channel.type,
                "status": status,
                "attempts": notification.attempts,
                "error": outcome.error,
            },
        )
        await session.commit()
        return status, True


async def sweep(*, batch_size: int = SWEEP_BATCH, now: dt.datetime | None = None) -> dict[str, int]:
    """Deliver a bounded batch of due notifications; returns ``{status: count}``."""
    now = now or utcnow()
    async with get_sessionmaker()() as session:
        ids = list(
            (
                await session.execute(
                    select(Notification.id)
                    .where(due_clause(now))
                    .order_by(
                        Notification.next_attempt_at.asc().nulls_first(), Notification.created_at, Notification.id
                    )
                    .limit(batch_size)
                    .with_for_update(skip_locked=True)
                )
            ).scalars()
        )
        await session.rollback()  # release the candidate locks; deliver() re-locks and re-checks each row
    counts: Counter[str] = Counter()
    for nid in ids:
        status, attempted = await _attempt(nid, now)
        if attempted and status is not None:
            counts[status] += 1
    return dict(counts)
