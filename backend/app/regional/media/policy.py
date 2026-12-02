"""Intake policy of image analysis (pure functions, no I/O): which image URLs may be fetched at all, and what an
accepted image file looks like before it is ever decoded.

**Hosts.** An image URL is fetched only from:

* ``telegram_web`` sources: Telegram's CDN for the public web preview, ``cdn1.telesco.pe`` ... ``cdn5.telesco.pe``
  (``TELEGRAM_CDN_HOSTS``). In the t.me/s markup a photo is the CSS ``background-image`` of a
  ``.tgme_widget_message_photo_wrap`` element. Checked 2026-12-02 without contacting Telegram: a third-party
  urlscan.io capture of a t.me page (September 2026) loads a ``/file/...`` JPEG from ``cdn4.telesco.pe``
  (149.154.165.137, inside Telegram's published range 149.154.160.0/20), and public t.me/s scrapers document
  ``cdn*.telesco.pe`` photo links. One third-party sample also shows ``cdn4.telegram-cdn.org``; that host is not
  confirmed, so it is **not** allowed (fail closed: such photos are skipped). The owner's smoke test re-checks this.
* ``rss`` and ``html`` sources: the hosts of the source's own config URLs plus its ``allowed_hosts`` (a CDN the
  admin registered), exactly the set ``app.regional.fetch`` pins the source to.
* No other connector: MTProto media download is not implemented (backlog), ransomware.live and GDELT carry no
  images, and onion images are never fetched.

https only, the default port, no user-info, at most 2048 characters, and the URL must survive ``redact_text``
unchanged (a URL that carries an e-mail address, a token or a number the masker hides is dropped, never fetched).

**Files.** At most 5 MB, at most 40 megapixels (checked by the sandboxed decoder) and at most 4 images per item.
JPEG, PNG and WebP only: the ``Content-Type`` header and the magic bytes must both say so and agree. The container
must end where the format ends (JPEG ``EOI``, PNG ``IEND``, the RIFF size of WebP) and no ZIP end-of-directory
record may sit in the tail, so a polyglot (an image with an archive appended) is refused before decoding.
"""

from __future__ import annotations

import datetime as dt
import struct
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.core.redact import redact_text
from app.models.regional import DEFAULT_MEDIA, MAX_MEDIA_URL, MAX_MEDIA_URLS
from app.regional.fetch import config_hosts, host_of
from app.regional.media.refs import ImageRef

MAX_IMAGES_PER_ITEM = MAX_MEDIA_URLS  # 4
MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 40_000_000
FILE_TTL = dt.timedelta(days=7)  # strict: a retention policy may shorten it, never lengthen it
TELEGRAM_CDN_HOSTS = frozenset(f"cdn{n}.telesco.pe" for n in range(1, 6))
TELEGRAM_WEB = "telegram_web"
WEB_CONNECTORS = frozenset({"rss", "html"})
MEDIA_CONNECTORS = WEB_CONNECTORS | {TELEGRAM_WEB}
# MIME type -> (Pillow format name, file extension)
FORMATS: Mapping[str, tuple[str, str]] = {
    "image/jpeg": ("JPEG", "jpg"),
    "image/png": ("PNG", "png"),
    "image/webp": ("WEBP", "webp"),
}
ACCEPT = "image/jpeg, image/png, image/webp"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"\x00\x00\x00\x00IEND\xaeB`\x82"
ZIP_EOCD = b"PK\x05\x06"
ZIP_TAIL = 65_535 + 22  # an end-of-central-directory record sits within this many bytes of a ZIP's end
JPEG_SLACK = 16  # zero/whitespace padding tolerated after a JPEG's EOI marker


# --------------------------------------------------------------------------- settings


def media_settings(row: Any) -> dict[str, Any]:
    return {**DEFAULT_MEDIA, **dict(getattr(row, "media", None) or {})}


def media_enabled(row: Any) -> bool:
    return media_settings(row).get("enabled") is True


def vision_switch(row: Any) -> bool:
    """Both media switches are on (the LLM switch and the Telegram gate are checked by the vision step)."""
    settings = media_settings(row)
    return settings.get("enabled") is True and settings.get("vision_enabled") is True


# --------------------------------------------------------------------------- URLs


def allowed_image_hosts(connector: str, config: Mapping[str, Any] | None) -> frozenset[str]:
    if connector == TELEGRAM_WEB:
        return TELEGRAM_CDN_HOSTS
    if connector in WEB_CONNECTORS:
        return config_hosts(dict(config or {}))
    return frozenset()


def clean_image_url(url: Any, allowed: frozenset[str]) -> str | None:
    """The URL without its fragment when it may be fetched, else ``None``."""
    if not isinstance(url, str):
        return None
    url = url.strip()
    if not url or len(url) > MAX_MEDIA_URL or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or parts.username is not None or parts.password is not None:
        return None
    if port not in (None, 443) or host_of(url) not in allowed:
        return None
    cleaned = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
    if redact_text(cleaned).text != cleaned:
        return None  # it carries something the masker hides (an e-mail, a token, an id): never fetched or stored
    return cleaned


def candidate_urls(connector: str, config: Mapping[str, Any] | None, refs: Iterable[Any]) -> list[str]:
    """At most ``MAX_IMAGES_PER_ITEM`` distinct fetchable URLs among ``refs`` for a source of ``connector``."""
    return pick_urls(refs, allowed_image_hosts(connector, config))


def pick_urls(refs: Iterable[Any], allowed: frozenset[str]) -> list[str]:
    """At most ``MAX_IMAGES_PER_ITEM`` distinct fetchable URLs among ``refs`` (``ImageRef`` or plain strings)."""
    if not allowed:
        return []
    out: list[str] = []
    for ref in refs:
        url = clean_image_url(ref.url if isinstance(ref, ImageRef) else ref, allowed)
        if url is not None and url not in out:
            out.append(url)
        if len(out) >= MAX_IMAGES_PER_ITEM:
            break
    return out


# --------------------------------------------------------------------------- files


def media_type(header: str | None) -> str | None:
    """``image/png`` from ``image/png; charset=binary`` (lower case), or ``None``."""
    if not header:
        return None
    return header.split(";", 1)[0].strip().lower() or None


def sniff(data: bytes) -> str | None:
    """The MIME type the magic bytes announce (JPEG, PNG or WebP only), or ``None``."""
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(PNG_SIGNATURE):
        return "image/png"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def structure_problem(data: bytes, mime: str) -> str | None:
    """A reason code when the file does not end where its format ends, or carries an appended archive."""
    if ZIP_EOCD in data[-ZIP_TAIL:]:
        return "polyglot"
    if mime == "image/jpeg":
        tail = data.rstrip(b"\x00\r\n\t ")
        if not tail.endswith(b"\xff\xd9") or len(data) - len(tail) > JPEG_SLACK:
            return "trailing_data"
    elif mime == "image/png":
        if not data.endswith(PNG_IEND):
            return "trailing_data"
    elif mime == "image/webp":
        (size,) = struct.unpack("<I", data[4:8])
        if size + 8 != len(data):
            return "trailing_data"
    else:
        return "unsupported_type"
    return None


def check_file(data: bytes, content_type: str | None) -> tuple[str | None, str | None]:
    """``(mime, None)`` for an acceptable file, else ``(None, reason code)``. Nothing is decoded here."""
    if not data:
        return None, "empty"
    if len(data) > MAX_IMAGE_BYTES:
        return None, "too_large"
    declared = media_type(content_type)
    if declared not in FORMATS:
        return None, "unsupported_type"
    sniffed = sniff(data)
    if sniffed is None:
        return None, "bad_magic"
    if sniffed != declared:
        return None, "type_mismatch"
    problem = structure_problem(data, sniffed)
    if problem is not None:
        return None, problem
    return sniffed, None
