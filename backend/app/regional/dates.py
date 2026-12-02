"""Date parsing shared by the Module 8 connectors and the Telegram page parser.

A leaf module (standard library only): ``app.regional.telegram.web`` imports it without loading the connectors
package, which itself imports the Telegram parser (the cycle this module breaks).
"""

from __future__ import annotations

import datetime as dt
import email.utils
import re
from collections.abc import Iterable
from typing import Any

_COMPACT = re.compile(r"^(\d{4})(\d{2})(\d{2})T?(\d{2})(\d{2})(\d{2})Z?$")


def to_utc(value: dt.datetime) -> dt.datetime:
    return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value.astimezone(dt.UTC)


def parse_datetime(value: Any, formats: Iterable[str] = ()) -> dt.datetime | None:
    """RFC 822 (RSS), ISO 8601 (Atom, APIs), GDELT's ``YYYYMMDDTHHMMSSZ`` or one of ``formats``; naive -> UTC."""
    if value is None:
        return None
    text = " ".join(str(value).split())
    if not text:
        return None
    for fmt in formats:
        try:
            return to_utc(dt.datetime.strptime(text, fmt))
        except ValueError:
            continue
    if m := _COMPACT.match(text):
        year, month, day, hour, minute, second = (int(g) for g in m.groups())
        try:
            return dt.datetime(year, month, day, hour, minute, second, tzinfo=dt.UTC)
        except ValueError:
            return None
    try:
        return to_utc(dt.datetime.fromisoformat(text.replace(" ", "T", 1) if "T" not in text else text))
    except ValueError:
        pass
    try:
        return to_utc(email.utils.parsedate_to_datetime(text))
    except (TypeError, ValueError, IndexError):
        return None
