"""Scrubbing for text that leaves the platform or is stored as a delivery error.

* ``mask_emails``: every e-mail address becomes its masked form (``j***@example.com``).
* ``sanitize_error``: delivery errors as stored in ``notifications.last_error`` / ``reports.error``. Known
  secrets are removed, URLs keep only ``scheme://host[:port]`` (webhook tokens live in paths and queries),
  ``key=value`` credentials and ``Authorization`` values are redacted, e-mails masked, whitespace collapsed
  and the result capped at ``MAX_ERROR_LENGTH`` characters.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from app.core.crypto import mask_email

MAX_ERROR_LENGTH = 500
REDACTED = "***"

EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)+")
_URL_RE = re.compile(r"\b([a-z][a-z0-9+.-]*://[^/\s?#'\"<>]+)[^\s'\"<>]*", re.IGNORECASE)
_AUTH_RE = re.compile(r"\b(authorization|proxy-authorization)(\s*[:=]\s*)(?:(bearer|basic|splunk|token)\s+)?\S+", re.I)
_KV_RE = re.compile(
    r"\b(token|access_token|api[_-]?key|apikey|key|secret|password|passwd|pwd|signature|sig|auth)(\s*[:=]\s*)\S+",
    re.IGNORECASE,
)


def mask_emails(text: str) -> str:
    return EMAIL_RE.sub(lambda m: mask_email(m.group(0)), text)


def url_origin(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        if parts.scheme and parts.hostname:
            host = parts.hostname
            return f"{parts.scheme}://{host}:{parts.port}" if parts.port else f"{parts.scheme}://{host}"
    except ValueError:
        return None
    return None


def sanitize_error(
    error: BaseException | str, *, secrets: Iterable[str | None] = (), limit: int = MAX_ERROR_LENGTH
) -> str:
    if isinstance(error, BaseException):
        detail = str(error)
        text = f"{type(error).__name__}: {detail}" if detail else type(error).__name__
    else:
        text = str(error)
    for secret in sorted((s for s in secrets if s), key=len, reverse=True):
        origin = url_origin(secret) if "://" in secret else None
        text = text.replace(secret, origin or REDACTED)
    text = _URL_RE.sub(lambda m: url_origin(m.group(0)) or m.group(1), text)
    text = _AUTH_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{(m.group(3) + ' ') if m.group(3) else ''}{REDACTED}", text)
    text = _KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = mask_emails(text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text
