"""Telegram post -> ``ReportObservation``: the data-minimisation boundary of both Telegram connectors.

Only these facts ever leave this module (both connectors build observations here, nowhere else):

* the channel username (from the source config, not from the post), the message id and the date;
* the text (Telethon ``message.message`` or the t.me/s text HTML; the report sink masks it with ``redact_text``);
* the message URL ``https://t.me/<username>/<id>``;
* whether the post had attachments and, for MTProto, the sha256 of each attachment's file metadata (kind, file id,
  DC, size, MIME type). MTProto media are never downloaded;
* for the web preview only (stage 5): up to 4 photo URLs on Telegram's CDN, as ``ImageRef`` in
  ``ReportObservation.media`` (fetched by the media worker only while media analysis is on).

Never read: ``from_id``, ``post_author`` (signatures), ``fwd_from``, ``reply_to`` / replies / comments, ``reactions``,
``views``, ``forwards``, ``via_bot_id``, ``entities`` or any user list. ``TELEGRAM_EXTRA_KEYS`` is the complete set of
``extra`` keys, and ``check_minimal`` refuses anything else before the observation is handed to the sink.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from dataclasses import dataclass, fields
from typing import Any

from app.feeds.base import ReportObservation
from app.models.regional import MAX_MEDIA, MAX_MEDIA_URLS
from app.regional.media.policy import TELEGRAM_CDN_HOSTS, clean_image_url
from app.regional.media.refs import ImageRef

TELEGRAM_EXTRA_KEYS = frozenset({"has_media", "media_sha256"})
OBSERVATION_FIELDS = frozenset(f.name for f in fields(ReportObservation))


def message_url(username: str, message_id: int) -> str:
    return f"https://t.me/{username}/{int(message_id)}"


def _utc(value: Any) -> dt.datetime | None:
    if not isinstance(value, dt.datetime):
        return None
    return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value.astimezone(dt.UTC)


def media_fingerprint(media: Any) -> str | None:
    """sha256 over an attachment's file metadata (kind, id, DC, size, MIME type); ``None`` when there is no file.

    The expiring ``file_reference`` bytes are left out on purpose: they rotate, so the same file would hash
    differently on every read.
    """
    if media is None:
        return None
    photo = getattr(media, "photo", None)
    document = getattr(media, "document", None)
    if photo is not None and getattr(photo, "id", None) is not None:
        sizes = []
        for size in getattr(photo, "sizes", None) or ():
            sizes.append(int(getattr(size, "size", 0) or 0))
            sizes.extend(int(s or 0) for s in getattr(size, "sizes", None) or ())
        parts = ["photo", str(photo.id), str(getattr(photo, "dc_id", "")), str(max(sizes, default=0)), "image/jpeg"]
    elif document is not None and getattr(document, "id", None) is not None:
        parts = [
            "document",
            str(document.id),
            str(getattr(document, "dc_id", "")),
            str(int(getattr(document, "size", 0) or 0)),
            str(getattr(document, "mime_type", "") or ""),
        ]
    else:
        return None
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


@dataclass(frozen=True)
class TelegramPost:
    """The minimal post shape both connectors reduce a message to."""

    message_id: int
    date: dt.datetime | None
    text: str
    has_media: bool = False
    media_sha256: tuple[str, ...] = ()
    image_urls: tuple[str, ...] = ()  # t.me/s photo URLs on Telegram's CDN (the MTProto reader never sets them)


def build_observation(username: str, post: TelegramPost) -> ReportObservation:
    extra: dict[str, Any] = {"has_media": bool(post.has_media or post.media_sha256 or post.image_urls)}
    if post.media_sha256:
        extra["media_sha256"] = list(post.media_sha256[:MAX_MEDIA])
    observation = ReportObservation(
        external_id=f"{username}/{int(post.message_id)}",
        url=message_url(username, post.message_id),
        title="",  # posts have no title: the sink uses the start of the masked text
        text=post.text,
        published_at=_utc(post.date),
        media=[ImageRef(url) for url in post.image_urls[:MAX_MEDIA_URLS]],
        extra=extra,
    )
    check_minimal(observation)
    return observation


def check_minimal(observation: ReportObservation) -> None:
    """Refuse an observation that carries anything outside the Telegram minimum (defence in depth)."""
    unknown = set(observation.extra) - TELEGRAM_EXTRA_KEYS
    if unknown:
        raise ValueError(f"telegram observation carries non-minimal fields: {sorted(unknown)}")
    if len(observation.media) > MAX_MEDIA_URLS or any(
        not isinstance(ref, ImageRef) or clean_image_url(ref.url, TELEGRAM_CDN_HOSTS) != ref.url
        for ref in observation.media
    ):
        raise ValueError("telegram observations carry no media objects, only Telegram CDN photo URLs")
    if observation.language is not None:
        raise ValueError("telegram observations carry no source-provided language")


def post_from_message(message: Any) -> TelegramPost | None:
    """Reduce a Telethon ``Message`` to ``TelegramPost``. Reads ``id``, ``date``, ``message`` and ``media`` only."""
    message_id = getattr(message, "id", None)
    if not isinstance(message_id, int) or message_id <= 0:
        return None
    media = getattr(message, "media", None)
    digest = media_fingerprint(media)
    return TelegramPost(
        message_id=message_id,
        date=_utc(getattr(message, "date", None)),
        text=str(getattr(message, "message", "") or ""),
        has_media=media is not None,
        media_sha256=(digest,) if digest else (),
    )


def observation_from_message(username: str, message: Any) -> ReportObservation | None:
    post = post_from_message(message)
    return build_observation(username, post) if post is not None else None
