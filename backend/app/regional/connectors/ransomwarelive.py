"""``ransomwarelive`` connector: ransomware.live API PRO, organization-level claim data for the five countries.

Facts used (verified 2026-12-02 from the official OpenAPI document https://api-pro.ransomware.live/swagger.json,
served by https://api-pro.ransomware.live/docs):

* base URL ``https://api-pro.ransomware.live``; every endpoint needs the ``X-API-KEY`` header (key from
  https://www.ransomware.live/my); limits 60 requests/minute and 500,000/month per key, HTTP 429 beyond them;
* ``GET /victims/?country=XX&year=YYYY&month=MM`` (ISO 3166-1 alpha-2; ``year`` must come with ``month``; filters
  AND together; ``date=discovered`` is the default). Victim objects carry ``victim`` (organization name),
  ``group``, ``attackdate``, ``discovered``, ``country``, ``activity`` (sector), ``website``, ``screenshot``,
  ``infostealer``, ``press``, ``id`` (Base64 of ``post_title@group_name``) and ``permalink``;
* ``GET /press/recent?country=XX``: the 100 most recent cyberattack press entries for a country. The OpenAPI document
  does not describe the fields of a press entry or the list wrapper of either endpoint, so both are read defensively
  (a JSON list, or the first list found under ``victims``/``press``/``data``/``results``/``items``).

Mapping (organization level only): the masked ``claimed_victim``, the sector, the country, the group name (an actor
term) and the discovered date. The item URL is the ransomware.live ``permalink`` when it is on that site; leak-site
links, screenshots, infostealer data, websites, descriptions, files, dumps and contact details are never read into an
observation. Titles name the group and sector, not the victim. Every victim item is a *claim* (``is_claim``).

Sources with this connector run under publication policy ``never`` (internal corroboration only) until the legal
review of the terms of use is done; the registry enforces it. Requests are spaced 2 s apart (well under 60/min).
The key travels only in the header and is scrubbed from every error by the runner (``sanitize_error``).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from app.feeds.base import Batch, FeedContext, ReportObservation, register_connector
from app.regional import fetch as regional_fetch
from app.regional.connectors.common import make_fetcher, stats_of
from app.regional.dates import parse_datetime

API_BASE = "https://api-pro.ransomware.live"
API_HOST = "api-pro.ransomware.live"
PERMALINK_HOSTS = frozenset({"www.ransomware.live", "ransomware.live"})
MIN_INTERVAL_SECONDS = 2.0
_LIST_KEYS = ("victims", "press", "data", "results", "items")
MAX_FIELD = 200


class RansomwareLiveError(Exception):
    """The API answered with an unexpected document."""


class MissingApiKey(regional_fetch.FetchPolicyError):
    pass


def _records(content: bytes) -> list[dict[str, Any]]:
    try:
        doc = json.loads(content)
    except ValueError:
        raise RansomwareLiveError("ransomware.live returned a non-JSON response") from None
    if isinstance(doc, dict):
        for key in _LIST_KEYS:
            if isinstance(doc.get(key), list):
                doc = doc[key]
                break
        else:
            return []
    if not isinstance(doc, list):
        raise RansomwareLiveError("ransomware.live returned an unexpected JSON document")
    return [r for r in doc if isinstance(r, dict)]


def _short(value: Any, limit: int = MAX_FIELD) -> str:
    return " ".join(str(value or "").split())[:limit]


def _permalink(value: Any) -> str | None:
    url = _short(value, 2048)
    if url.startswith("https://") and regional_fetch.host_of(url) in PERMALINK_HOSTS:
        return url
    return None


def months_to_query(cursor: dict[str, Any], now: dt.datetime) -> list[tuple[int, int]]:
    """The current month, plus the previous one on the first run or when the last run was in an earlier month."""
    current = (now.year, now.month)
    previous = (now.year - 1, 12) if now.month == 1 else (now.year, now.month - 1)
    last = parse_datetime(cursor.get("last_run"))
    if last is None or (last.year, last.month) != current:
        return [previous, current]
    return [current]


def map_victim(record: dict[str, Any], country: str) -> ReportObservation | None:
    victim = _short(record.get("victim") or record.get("post_title"))
    group = _short(record.get("group") or record.get("group_name"), 100)
    if not victim or not group:
        return None
    sector = _short(record.get("activity"), 100) or None
    reported_country = _short(record.get("country"), 2).upper() or country
    discovered = parse_datetime(record.get("discovered")) or parse_datetime(record.get("attackdate"))
    ident = _short(record.get("id"), 512) or f"{victim}@{group}"
    sector_text = f"{sector} organization" if sector else "organization"
    title = f"{group} ransomware group claims an attack on a {sector_text} in {reported_country}"
    when = f" Listing first seen {discovered.date().isoformat()}." if discovered else ""
    return ReportObservation(
        external_id="victim:" + hashlib.sha256(ident.encode()).hexdigest()[:40],
        url=_permalink(record.get("permalink")),
        title=title,
        text=f"{title}. This is an unverified claim by the group.{when}",
        published_at=discovered,
        language="en",
        extra={
            "claimed_victim": victim,
            "sector": sector,
            "country": reported_country,
            "actor": group,
            "is_claim": True,
        },
    )


def map_press(record: dict[str, Any], country: str) -> ReportObservation | None:
    title = _short(record.get("title") or record.get("headline"), 500)
    url = _short(record.get("url") or record.get("link"), 2048)
    if not title or not url.startswith("https://"):
        return None
    published = parse_datetime(record.get("date") or record.get("published") or record.get("added"))
    summary = _short(record.get("summary") or record.get("description"), 1000)
    return ReportObservation(
        external_id="press:" + hashlib.sha256(url.encode()).hexdigest()[:40],
        url=url,
        title=title,
        text=summary or title,
        published_at=published,
        extra={"country": country, "is_claim": False},
    )


@register_connector
class RansomwareLiveConnector:
    key: ClassVar[str] = "ransomwarelive"
    requires_key: ClassVar[bool] = True
    integration_name: ClassVar[str] = "ransomwarelive"

    def __init__(self, *, sleep: regional_fetch.Sleep | None = None, clock: regional_fetch.Clock | None = None):
        self._sleep = sleep
        self._clock = clock

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        if not ctx.api_key:
            raise MissingApiKey("the ransomwarelive integration has no API key")
        config = ctx.source_config
        fetcher = make_fetcher(
            ctx,
            frozenset({API_HOST}),
            check_robots=False,
            interval_floor=MIN_INTERVAL_SECONDS,
            sleep=self._sleep,
            clock=self._clock,
        )
        headers = {"X-API-KEY": ctx.api_key}
        months = months_to_query(dict(ctx.cursor or {}), ctx.now)
        reports: list[ReportObservation] = []
        fetched = 0
        for country in config["countries"]:
            for year, month in months:
                response = await fetcher.get(
                    f"{API_BASE}/victims/",
                    params={"country": country, "year": f"{year:04d}", "month": f"{month:02d}"},
                    headers=headers,
                    accept="application/json",
                )
                records = _records(response.content) if response is not None else []
                fetched += len(records)
                reports.extend(r for r in (map_victim(rec, country) for rec in records) if r is not None)
            if config.get("include_press", True):
                response = await fetcher.get(
                    f"{API_BASE}/press/recent", params={"country": country}, headers=headers, accept="application/json"
                )
                records = _records(response.content) if response is not None else []
                fetched += len(records)
                reports.extend(r for r in (map_press(rec, country) for rec in records) if r is not None)
        yield Batch(
            reports=reports,
            cursor={"last_run": ctx.now.astimezone(dt.UTC).isoformat()},
            fetched=fetched,
            stats=stats_of(fetcher),
        )
