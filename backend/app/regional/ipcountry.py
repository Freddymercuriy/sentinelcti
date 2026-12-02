"""IP -> country for the five Central Asian countries, from the RIPE NCC "delegated-extended" statistics file.

* ``parse_delegated(lines)`` keeps ``allocated``/``assigned`` ipv4/ipv6 rows of UZ, KZ, KG, TJ and TM. IPv4 rows give
  a start address and an address count (not always a CIDR block: split with ``summarize_address_range``); IPv6 rows
  give a prefix length. The header's serial date becomes ``source_date``.
* ``lookup_country(session, ip)``: the most specific ``ip_country_ranges`` row containing ``ip`` (GiST inet_ops).
* ``refresh(session)``: download, parse and replace the table. Disabled unless ``SENTINEL_REGIONAL_IPCOUNTRY_ENABLED``
  is true, and NOT scheduled (``app.regional.tasks`` has an empty ``BEAT_SCHEDULE``): the owner clears a legal
  question on the file's terms of use first. The file holds registry data about address blocks, not personal data.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import logging
from collections.abc import Iterable
from dataclasses import dataclass
from typing import cast

import httpx
from sqlalchemy import Table, delete, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.http import fetch, outbound_client
from app.models import IpCountryRange
from app.models.regional import COUNTRIES

logger = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
KEPT_STATUSES = frozenset({"allocated", "assigned"})
INSERT_CHUNK = 1000
_LOOKUP = text(
    "SELECT country FROM ip_country_ranges WHERE cidr >>= CAST(:ip AS inet) ORDER BY masklen(cidr) DESC LIMIT 1"
)


class InvalidDelegatedFile(ValueError):
    """The input is not a delegated(-extended) statistics file."""


class IpCountryDisabled(RuntimeError):
    """The refresh is switched off (``regional_ipcountry_enabled``)."""


@dataclass(frozen=True)
class ParsedRanges:
    source_date: dt.date
    ranges: list[tuple[Network, str]]
    skipped: int


def _header_date(fields: list[str]) -> dt.date:
    for value in (fields[2], fields[5] if len(fields) > 5 else ""):
        try:
            return dt.datetime.strptime(value, "%Y%m%d").date()
        except ValueError:
            continue
    raise InvalidDelegatedFile("the header has no valid date")


def parse_delegated(lines: Iterable[str]) -> ParsedRanges:
    source_date: dt.date | None = None
    ranges: list[tuple[Network, str]] = []
    skipped = 0
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split("|")
        if source_date is None:
            if len(fields) < 7 or not fields[0][:1].isdigit():
                raise InvalidDelegatedFile("the file does not start with a version header")
            source_date = _header_date(fields)
            continue
        if len(fields) < 7 or fields[-1] == "summary" or fields[5] == "summary":
            continue
        _, country, kind, start, value, _, status = fields[:7]
        if country not in COUNTRIES or kind not in ("ipv4", "ipv6") or status not in KEPT_STATUSES:
            continue
        try:
            if kind == "ipv4":
                first = ipaddress.IPv4Address(start)
                count = int(value)
                if count < 1:
                    raise ValueError("empty range")
                last = ipaddress.IPv4Address(int(first) + count - 1)
                ranges.extend((net, country) for net in ipaddress.summarize_address_range(first, last))
            else:
                ranges.append((ipaddress.IPv6Network(f"{start}/{int(value)}"), country))
        except (ValueError, ipaddress.AddressValueError, ipaddress.NetmaskValueError):
            skipped += 1
    if source_date is None:
        raise InvalidDelegatedFile("the file is empty")
    return ParsedRanges(source_date=source_date, ranges=ranges, skipped=skipped)


async def lookup_country(session: AsyncSession, ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    country = await session.scalar(_LOOKUP, {"ip": str(address)})
    return str(country) if country is not None else None


async def replace_ranges(session: AsyncSession, parsed: ParsedRanges) -> int:
    """Replace the table's content in the caller's transaction; returns the number of ranges stored."""
    table = cast(Table, IpCountryRange.__table__)
    await session.execute(delete(table))
    rows = [{"cidr": str(net), "country": country, "source_date": parsed.source_date} for net, country in parsed.ranges]
    for start in range(0, len(rows), INSERT_CHUNK):
        await session.execute(pg_insert(table).values(rows[start : start + INSERT_CHUNK]).on_conflict_do_nothing())
    return len(rows)


async def refresh(session: AsyncSession, *, client: httpx.AsyncClient | None = None) -> int:
    settings = get_settings()
    if not settings.regional_ipcountry_enabled:
        raise IpCountryDisabled("the IP-to-country refresh is disabled (SENTINEL_REGIONAL_IPCOUNTRY_ENABLED)")
    own = client is None
    http = client or outbound_client(timeout=120.0)
    try:
        result = await fetch(http, "GET", settings.regional_ipcountry_url)
        result.raise_for_status()
    finally:
        if own:
            await http.aclose()
    parsed = parse_delegated(result.text.splitlines())
    count = await replace_ranges(session, parsed)
    logger.info(
        "ip country ranges refreshed",
        extra={"ranges": count, "skipped": parsed.skipped, "source_date": parsed.source_date.isoformat()},
    )
    return count
