"""``onion`` connector: listing pages of a leak site, read over Tor by the darkweb worker only (Module 8 stage 6).

Config (``app.regional.connector_configs.OnionConfig``). The owner enters the address personally: it is never seeded,
searched for or derived. ``base_url`` (a v3 onion address), ``list_paths`` (1-10 listing pages; nothing else is ever
requested), ``group`` (the actor the site belongs to, as the owner names it) and a CSS-selector profile: optional
``list_selector`` (scope), ``item_selector`` (one node per listing; required before enabling) and, relative to an
item, ``victim_selector`` (the claimed victim organisation) and/or ``title_selector`` (at least one is required),
``date_selector`` (``datetime``/``content`` attribute or the text, parsed with ``date_formats`` first, then ISO 8601
or RFC 822) and ``summary_selector``. One GET per listed path through ``app.regional.darkweb.client`` (Tor only,
text/html <= 2 MB, no redirects, no cookies); one batch per path, so a later failure keeps what was already read.

Parsing reads text only. Script, style, template, iframe, svg, object, embed and noscript content is dropped
first, and no attribute that holds a link (href, src, srcset, action) is ever read: nothing on a page can make the
reader fetch anything else. When the item selector finds nothing and the page asks for a password or a CAPTCHA (a
password field, a known challenge interstitial, or a form plus the word "captcha"), the run fails with
``AccessBlocked``; nothing is ever submitted or solved.

Each listing becomes a ``ReportObservation`` shaped like a ransomware.live claim: the title names the group but never
the victim ("<group> leak site claims an attack on an organisation"); the claimed victim goes to
``extra["claimed_victim"]`` (masked by the report sink, shown only under the incident's victim-disclosure rule);
the listing's own title and summary go into the text with the victim's name replaced by ``[claimed victim]``;
``is_claim`` is true; there is no URL (an onion link is never stored, linked or published). The external id hashes
the victim (or the listing title), so a listing seen again only refreshes the stored item. The actor is the
configured ``group``; the pipeline adds the dictionary actor terms it finds in the text.

Downstream: the pipeline region-scores the claimed victim with the rest of the text (a victim domain under ``.uz``
counts), the LLM gate never lets onion content reach a model (``app.regional.llm.gate``), and the publication policy
of onion sources is locked to ``never`` (``app.regional.registry``).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any, ClassVar

from selectolax.lexbor import LexborHTMLParser, LexborNode

from app.config import get_settings
from app.core.http import ResponseTooLarge
from app.feeds.base import Batch, FeedContext, ReportObservation, register_connector
from app.regional import fetch as regional_fetch
from app.regional.connectors.common import max_items
from app.regional.darkweb.client import OnionClient
from app.regional.dates import parse_datetime

DROP_TAGS = ["script", "style", "noscript", "template", "iframe", "svg", "object", "embed"]
MAX_FIELD_CHARS = 2000  # per field, before the report sink masks and cuts (title 500, snippet 1000)
MAX_VICTIM_CHARS = 300
VICTIM_PLACEHOLDER = "[claimed victim]"


class OnionConnectorError(regional_fetch.FetchPolicyError):
    """An unexpected failure inside the onion connector, reported without any detail that could name the site."""


@dataclass(frozen=True)
class Listing:
    victim: str
    title: str
    published_at: dt.datetime | None
    summary: str


# --------------------------------------------------------------------------- parsing


def _text(node: LexborNode | None, limit: int = MAX_FIELD_CHARS) -> str:
    if node is None:
        return ""
    return " ".join(node.text(deep=True, separator=" ", strip=True).split())[:limit]


def _date(node: LexborNode | None, formats: list[str]) -> dt.datetime | None:
    if node is None:
        return None
    attrs = node.attributes
    return parse_datetime(attrs.get("datetime") or attrs.get("content") or _text(node, 100), formats)


def is_wall(tree: LexborHTMLParser, html: bytes) -> bool:
    """A login or CAPTCHA page (never answered)."""
    if regional_fetch.has_challenge_marker(html):
        return True
    if tree.css_first('input[type="password"]') is not None:
        return True
    return tree.css_first("form") is not None and b"captcha" in html.lower()


def parse_listing(html: bytes, config: dict[str, Any], *, limit: int) -> list[Listing]:
    """At most ``limit`` listings of one page, in page order (a listing needs a victim or a title)."""
    tree = LexborHTMLParser(html.decode("utf-8", errors="replace"))
    tree.strip_tags(DROP_TAGS)
    scope: Any = tree.css_first(config["list_selector"]) if config.get("list_selector") else tree
    nodes = scope.css(config["item_selector"]) if scope is not None else []
    formats = [str(f) for f in config.get("date_formats") or ()]
    victim_selector, title_selector = config.get("victim_selector"), config.get("title_selector")
    date_selector, summary_selector = config.get("date_selector"), config.get("summary_selector")
    out: list[Listing] = []
    for node in nodes:
        if len(out) >= limit:
            break
        victim = _text(node.css_first(victim_selector), MAX_VICTIM_CHARS) if victim_selector else ""
        title = _text(node.css_first(title_selector)) if title_selector else ""
        if not victim and not title:
            continue
        out.append(
            Listing(
                victim=victim,
                title=title,
                published_at=_date(node.css_first(date_selector), formats) if date_selector else None,
                summary=_text(node.css_first(summary_selector)) if summary_selector else "",
            )
        )
    if not out and is_wall(tree, html):
        raise regional_fetch.AccessBlocked(
            "the listing page asks for a login or a CAPTCHA; nothing is ever submitted or solved"
        )
    return out


# --------------------------------------------------------------------------- mapping


def hide_victim(text: str, victim: str) -> str:
    """``text`` with every occurrence of ``victim`` (case-insensitive) replaced by ``[claimed victim]``."""
    if not text or not victim:
        return text
    return re.sub(re.escape(victim), VICTIM_PLACEHOLDER, text, flags=re.IGNORECASE)


def listing_id(listing: Listing) -> str:
    return hashlib.sha256((listing.victim or listing.title).casefold().encode()).hexdigest()


def to_observation(listing: Listing, group: str | None) -> ReportObservation:
    digest = listing_id(listing)
    title = (
        f"{group} leak site claims an attack on an organisation"
        if group
        else ("A leak site claims an attack on an organisation")
    )
    parts = [f"{title}. This is an unverified claim."]
    listing_title = hide_victim(listing.title, listing.victim)
    if listing_title and listing_title != VICTIM_PLACEHOLDER:
        parts.append(f"Listing title: {listing_title}.")
    summary = hide_victim(listing.summary, listing.victim)
    if summary:
        parts.append(summary)
    if listing.published_at is not None:
        parts.append(f"Listed {listing.published_at.date().isoformat()}.")
    parts.append(f"Listing ref {digest[:8]}.")
    extra: dict[str, Any] = {"is_claim": True}
    if listing.victim:
        extra["claimed_victim"] = listing.victim
    if group:
        extra["actor"] = group
    return ReportObservation(
        external_id="onion:" + digest[:40],
        url=None,
        title=title,
        text=" ".join(parts),
        published_at=listing.published_at,
        extra=extra,
    )


# --------------------------------------------------------------------------- connector


@register_connector
class OnionConnector:
    key: ClassVar[str] = "onion"
    requires_key: ClassVar[bool] = False

    def __init__(
        self,
        *,
        sleep: regional_fetch.Sleep | None = None,
        clock: regional_fetch.Clock | None = None,
        proxy: str | None = None,
        redis: Any = None,
    ):
        self._sleep = sleep
        self._clock = clock
        self._proxy = proxy  # tests only; production reads SENTINEL_DARKWEB_PROXY_URL
        self._redis = redis

    def _client(self, config: dict[str, Any]) -> OnionClient:
        settings = get_settings()
        interval = float(config.get("min_interval_seconds") or settings.darkweb_min_host_interval_seconds)
        kwargs: dict[str, Any] = {}
        if self._sleep is not None:
            kwargs["sleep"] = self._sleep
        if self._clock is not None:
            kwargs["clock"] = self._clock
        return OnionClient(
            base_url=str(config.get("base_url") or ""),
            list_paths=tuple(config.get("list_paths") or ()),
            interval=interval,
            max_bytes=int(config.get("max_bytes") or 0) or settings.regional_fetch_max_bytes,
            proxy=self._proxy,
            redis=self._redis,
            **kwargs,
        )

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        config = ctx.source_config
        if not config.get("item_selector") or not (config.get("victim_selector") or config.get("title_selector")):
            raise regional_fetch.FetchPolicyError("the onion source has no complete selector profile")
        group = " ".join(str(config.get("group") or "").split()) or None
        budget = max_items(config)
        seen: set[str] = set()
        try:
            async with self._client(config) as client:
                for path in client.list_paths:
                    if budget <= 0:
                        break
                    page = await client.get(path)
                    listings = parse_listing(page, config, limit=budget)
                    reports = []
                    for listing in listings:
                        observation = to_observation(listing, group)
                        if observation.external_id not in seen:
                            seen.add(observation.external_id or "")
                            reports.append(observation)
                    budget -= len(reports)
                    stats = {k: int(v) for k, v in client.stats.items() if v}
                    client.stats.clear()
                    yield Batch(reports=reports, cursor={}, fetched=len(listings), stats=stats)
        except (regional_fetch.FetchPolicyError, ResponseTooLarge):
            raise
        except Exception as exc:  # never let a library message (it may quote the onion URL) reach the run error
            raise OnionConnectorError(f"{type(exc).__name__} in the onion connector") from None
