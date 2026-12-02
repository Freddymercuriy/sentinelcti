"""``html`` connector: news list pages (CERT/regulator sites without a feed) read with a CSS-selector profile.

The profile lives in the source config (validated on save, required before enabling; see
``app.regional.connector_configs.HtmlConfig``):

* ``url`` (the list page), optional ``list_selector`` (scope) and ``item_selector`` (one node per news item);
* relative to an item: ``link_selector`` (an element with ``href``; the item itself when it is an ``<a>``),
  ``title_selector`` (default: the link text), ``date_selector`` (``datetime``/``content`` attribute or text, parsed
  with ``date_formats`` first, then ISO 8601/RFC 822) and ``summary_selector``;
* ``fetch_article`` (default off), ``article_selector`` and ``max_articles_per_run`` (default 10, max 30).

Images (stage 5): when an article is fetched, its ``og:image`` (``<meta property="og:image" content=...>``, resolved
against the article URL) becomes an ``ImageRef``; the report sink keeps it only while media analysis is on, and only
on the source's own or ``allowed_hosts`` hosts.

Rules: links are resolved against the list URL and kept only when they are https on the list page's own host (other
links are dropped, never fetched). An article is fetched only when ``fetch_article`` is on, its link is on that same
host and it was not seen in an earlier run (the cursor keeps short hashes of the last 500 links). Script, style and
template content is ignored. Parsing uses selectolax (Lexbor HTML5 parser).
"""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import urljoin, urlsplit

from selectolax.lexbor import LexborHTMLParser, LexborNode

from app.feeds.base import Batch, FeedContext, ReportObservation, register_connector
from app.regional import fetch as regional_fetch
from app.regional.connectors.common import make_fetcher, max_items, stats_of
from app.regional.dates import parse_datetime
from app.regional.media.refs import ImageRef

SEEN_LIMIT = 500
DEFAULT_MAX_ARTICLES = 10
_DROP_TAGS = ["script", "style", "noscript", "template", "iframe", "svg"]


def _node_text(node: LexborNode | None) -> str:
    if node is None:
        return ""
    return " ".join(node.text(deep=True, separator=" ", strip=True).split())


def _clean_tree(html: bytes) -> LexborHTMLParser:
    tree = LexborHTMLParser(html.decode("utf-8", errors="replace"))
    tree.strip_tags(_DROP_TAGS)
    return tree


def link_hash(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:16]


def parse_list(html: bytes, config: dict[str, Any]) -> list[ReportObservation]:
    """Items of a list page, in page order, with same-host https links only."""
    base = str(config["url"])
    base_host = regional_fetch.host_of(base)
    tree = _clean_tree(html)
    scope: Any = tree
    if config.get("list_selector"):
        scope = tree.css_first(config["list_selector"])
        if scope is None:
            return []
    formats = list(config.get("date_formats") or ())
    out: list[ReportObservation] = []
    seen: set[str] = set()
    for node in scope.css(config["item_selector"]):
        link_node = node if node.tag == "a" else node.css_first(config["link_selector"])
        href = (link_node.attributes.get("href") or "").strip() if link_node is not None else ""
        if not href:
            continue
        url = urljoin(base, href).split("#", 1)[0]
        if urlsplit(url).scheme != "https" or regional_fetch.host_of(url) != base_host or url in seen:
            continue
        seen.add(url)
        title_node = node.css_first(config["title_selector"]) if config.get("title_selector") else link_node
        title = _node_text(title_node) or _node_text(link_node)
        published = None
        if config.get("date_selector"):
            date_node = node.css_first(config["date_selector"])
            if date_node is not None:
                attrs = date_node.attributes
                raw = attrs.get("datetime") or attrs.get("content") or _node_text(date_node)
                published = parse_datetime(raw, formats)
        summary = _node_text(node.css_first(config["summary_selector"])) if config.get("summary_selector") else ""
        out.append(ReportObservation(external_id=url, url=url, title=title, text=summary, published_at=published))
    return out


def parse_article(html: bytes, selector: str) -> str:
    return _node_text(_clean_tree(html).css_first(selector))


def article_image(html: bytes, page_url: str) -> str | None:
    """The article's ``og:image`` URL (absolute), or ``None``."""
    node = _clean_tree(html).css_first('meta[property="og:image"]')
    content = (node.attributes.get("content") or "").strip() if node is not None else ""
    return urljoin(page_url, content).split("#", 1)[0] if content else None


@register_connector
class HtmlConnector:
    key: ClassVar[str] = "html"
    requires_key: ClassVar[bool] = False

    def __init__(self, *, sleep: regional_fetch.Sleep | None = None, clock: regional_fetch.Clock | None = None):
        self._sleep = sleep
        self._clock = clock

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        config = ctx.source_config
        if not config.get("item_selector") or not config.get("link_selector"):
            raise regional_fetch.FetchPolicyError("the html source has no complete selector profile")
        fetcher = make_fetcher(
            ctx, regional_fetch.config_hosts(config), check_robots=True, sleep=self._sleep, clock=self._clock
        )
        cursor = dict(ctx.cursor or {})
        response = await fetcher.get(
            str(config["url"]), etag=cursor.get("etag"), last_modified=cursor.get("last_modified"), accept="text/html"
        )
        if response is None or response.not_modified:
            yield Batch(cursor=cursor, fetched=0, stats=stats_of(fetcher))
            return
        listed = parse_list(response.content, config)
        seen = list(cursor.get("seen") or [])
        seen_set = set(seen)
        fresh = [item for item in listed if link_hash(item.url or "") not in seen_set][: max_items(config)]
        articles = 0
        if config.get("fetch_article") and config.get("article_selector"):
            budget = int(config.get("max_articles_per_run") or DEFAULT_MAX_ARTICLES)
            enriched = []
            for item in fresh:
                if articles < budget and item.url:
                    page = await fetcher.get(item.url, accept="text/html")
                    articles += 1
                    if page is not None and not page.not_modified:
                        body = parse_article(page.content, config["article_selector"])
                        image = article_image(page.content, item.url)
                        if body or image:
                            item = ReportObservation(
                                external_id=item.external_id,
                                url=item.url,
                                title=item.title,
                                text=body or item.text,
                                published_at=item.published_at,
                                media=[ImageRef(image)] if image else [],
                            )
                enriched.append(item)
            fresh = enriched
        seen = [*(link_hash(item.url or "") for item in fresh), *seen][:SEEN_LIMIT]
        new_cursor = {"etag": response.etag, "last_modified": response.last_modified, "seen": seen}
        yield Batch(
            reports=fresh,
            cursor={k: v for k, v in new_cursor.items() if v is not None},
            fetched=len(listed),
            stats=stats_of(fetcher, articles_fetched=articles),
        )
