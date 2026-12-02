"""``gdelt`` connector: the GDELT DOC 2.0 API (https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/), ArtList mode.

Facts used (verified 2026-12-02 against the blog post above and one keyless call to the public endpoint):

* endpoint ``https://api.gdeltproject.org/api/v2/doc/doc``; parameters ``query``, ``mode=ArtList``,
  ``format=json``, ``maxrecords`` (default 75, max 250), ``startdatetime``/``enddatetime`` (``YYYYMMDDHHMMSS``,
  within the rolling 3-month window) and ``sort=DateDesc``;
* ``sourcecountry:`` inside the query takes a 2-letter FIPS code: UZ, KZ, KG, TI (Tajikistan), TX (Turkmenistan);
  several are combined as ``(sourcecountry:UZ OR sourcecountry:KZ)``;
* the JSON body is ``{"articles": [...]}`` with ``url``, ``url_mobile``, ``title``, ``seendate``
  (``YYYYMMDDTHHMMSSZ``), ``socialimage``, ``domain``, ``language`` (a name, e.g. "Russian") and ``sourcecountry``
  (a name); an empty result is ``{}``. Errors come back as plain text, never echoed here.

Only titles, URLs, domain, language and seen-date are available, so an item's text is its title. The time window
runs from the cursor's ``end`` (first run: the last 24 hours) to now, capped to GDELT's 3-month window. One request
per run; requests to the API host are spaced at least 5 s apart. GDELT states no rate limit; the 5 s spacing is ours.
The API is a documented machine interface, so robots.txt is not consulted (see ``app.regional.fetch``).
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from app.feeds.base import Batch, FeedContext, ReportObservation, register_connector
from app.regional import fetch as regional_fetch
from app.regional.connectors.common import make_fetcher, stats_of
from app.regional.dates import parse_datetime

API_URL = "https://api.gdeltproject.org/api/v2/doc/doc"
API_HOST = "api.gdeltproject.org"
MIN_INTERVAL_SECONDS = 5.0
DEFAULT_MAX_RECORDS = 75
FIRST_WINDOW = dt.timedelta(hours=24)
MAX_WINDOW = dt.timedelta(days=89)  # GDELT's rolling window is 3 months
DATETIME_FORMAT = "%Y%m%d%H%M%S"
LANGUAGES = {
    "english": "en",
    "russian": "ru",
    "uzbek": "uz",
    "kazakh": "kk",
    "kyrgyz": "ky",
    "tajik": "tg",
    "turkmen": "tk",
    "turkish": "tr",
    "chinese": "zh",
    "persian": "fa",
}


class GdeltError(Exception):
    """GDELT answered with something other than the documented JSON body."""


def build_query(query: str, countries: list[str]) -> str:
    filters = [f"sourcecountry:{c}" for c in countries]
    country_part = filters[0] if len(filters) == 1 else "(" + " OR ".join(filters) + ")"
    return f"({query}) {country_part}"


def window(cursor: dict[str, Any], now: dt.datetime) -> tuple[dt.datetime, dt.datetime]:
    end = now.astimezone(dt.UTC).replace(microsecond=0)
    start = parse_datetime(cursor.get("end")) or end - FIRST_WINDOW
    return max(start, end - MAX_WINDOW), end


def parse_articles(content: bytes) -> list[ReportObservation]:
    try:
        doc = json.loads(content)
    except ValueError:
        raise GdeltError("GDELT returned a non-JSON response") from None
    if not isinstance(doc, dict):
        raise GdeltError("GDELT returned an unexpected JSON document")
    out = []
    for article in doc.get("articles") or []:
        if not isinstance(article, dict):
            continue
        url = str(article.get("url") or "").strip()
        title = " ".join(str(article.get("title") or "").split())
        if not url or not title:
            continue
        language = LANGUAGES.get(str(article.get("language") or "").strip().lower())
        out.append(
            ReportObservation(
                external_id=url,
                url=url,
                title=title,
                text=title,
                published_at=parse_datetime(article.get("seendate")),
                language=language,
                extra={"domain": str(article.get("domain") or "")[:253]},
            )
        )
    return out


@register_connector
class GdeltConnector:
    key: ClassVar[str] = "gdelt"
    requires_key: ClassVar[bool] = False

    def __init__(self, *, sleep: regional_fetch.Sleep | None = None, clock: regional_fetch.Clock | None = None):
        self._sleep = sleep
        self._clock = clock

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        config = ctx.source_config
        fetcher = make_fetcher(
            ctx,
            frozenset({API_HOST}),
            check_robots=False,
            interval_floor=MIN_INTERVAL_SECONDS,
            sleep=self._sleep,
            clock=self._clock,
        )
        start, end = window(dict(ctx.cursor or {}), ctx.now)
        params = {
            "query": build_query(str(config["query"]), list(config["countries"])),
            "mode": "ArtList",
            "format": "json",
            "maxrecords": str(int(config.get("max_records") or DEFAULT_MAX_RECORDS)),
            "startdatetime": start.strftime(DATETIME_FORMAT),
            "enddatetime": end.strftime(DATETIME_FORMAT),
            "sort": "DateDesc",
        }
        response = await fetcher.get(API_URL, params=params, accept="application/json")
        articles = parse_articles(response.content) if response is not None else []
        yield Batch(
            reports=articles,
            cursor={"end": end.strftime(DATETIME_FORMAT)},
            fetched=len(articles),
            stats=stats_of(fetcher),
        )
