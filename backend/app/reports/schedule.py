"""Report schedules: 5-field cron (croniter) in an IANA timezone (zoneinfo).

``next_run`` computes the next fire time in the definition's timezone (so "07:00 every Monday" follows DST)
and returns it in UTC for storage. Schedules more frequent than hourly are rejected (disk/notification flood).
"""

from __future__ import annotations

import datetime as dt
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from croniter import croniter

MIN_INTERVAL = dt.timedelta(hours=1)
_FIELD_RE = re.compile(r"^[0-9A-Za-z*/,\-]+$")
_REFERENCE = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)


def validate_cron(expr: str) -> str:
    expr = " ".join((expr or "").split())
    parts = expr.split(" ")
    if not expr or len(expr) > 100 or len(parts) != 5 or not all(_FIELD_RE.match(p) for p in parts):
        raise ValueError("schedule_cron must be a 5-field cron expression (minute hour day month weekday)")
    if not croniter.is_valid(expr):
        raise ValueError("schedule_cron is not a valid cron expression")
    runs = croniter(expr, _REFERENCE)
    previous = runs.get_next(dt.datetime)
    for _ in range(48):
        current = runs.get_next(dt.datetime)
        if current - previous < MIN_INTERVAL:
            raise ValueError("schedules more frequent than hourly are not allowed")
        previous = current
    return expr


def validate_timezone(tz: str) -> str:
    if not tz or len(tz) > 64 or ".." in tz or tz.startswith("/"):
        raise ValueError("timezone must be an IANA time zone name, e.g. Europe/Berlin")
    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise ValueError("timezone must be an IANA time zone name, e.g. Europe/Berlin") from None
    return tz


def next_run(cron: str, tz: str, after: dt.datetime) -> dt.datetime:
    local = after.astimezone(ZoneInfo(tz))
    nxt = croniter(cron, local).get_next(dt.datetime)
    return nxt.astimezone(dt.UTC)
