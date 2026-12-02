"""``rss`` connector: RSS 2.0, Atom 1.0 and RSS 1.0 (RDF) feeds of registered regional sources.

* One conditional GET of ``config.url`` per run through ``app.regional.fetch`` (host pinning, robots.txt, per-host
  spacing, 2 MB cap, same-host redirects only). ``304`` ends the run with no items.
* Parsed with ``defusedxml`` (no entity expansion, no external entities or DTD retrieval: billion-laughs and XXE
  payloads are rejected). Malformed XML fails the run with a short, sanitized error.
* Per entry: ``external_id`` = guid / id / rdf:about (else the link); ``url`` = link; ``published_at`` =
  pubDate / published / updated / dc:date; ``text`` = content:encoded / content / description / summary (HTML; the
  report sink turns it into text with ``html_to_text`` and masks it). Links inside the content are never followed.
* Images (stage 5): an RSS ``enclosure``, a Media RSS ``media:content`` (``medium="image"`` or an ``image/*`` type)
  or an Atom ``link rel="enclosure"`` with an ``image/*`` type becomes an ``ImageRef`` (at most 4 per entry). The
  report sink keeps them only while media analysis is on, and only on the source's own or ``allowed_hosts`` hosts.
* Cursor: ``etag``, ``last_modified`` and ``newest`` (the newest entry date seen). Entries strictly older than
  ``newest`` are skipped; the sink deduplicates the rest. At most ``max_items`` entries per run.
"""

from __future__ import annotations

import datetime as dt
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import fromstring

from app.feeds.base import Batch, FeedContext, ReportObservation, register_connector
from app.regional import fetch as regional_fetch
from app.regional.connectors.common import make_fetcher, max_items, stats_of
from app.regional.dates import parse_datetime
from app.regional.media.refs import ImageRef

ATOM = "{http://www.w3.org/2005/Atom}"
RSS1 = "{http://purl.org/rss/1.0/}"
RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
DC = "{http://purl.org/dc/elements/1.1/}"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}"
MEDIA = "{http://search.yahoo.com/mrss/}"
MAX_IMAGE_REFS = 4
ACCEPT = "application/rss+xml, application/atom+xml, application/rdf+xml, application/xml;q=0.9, text/xml;q=0.8"


class FeedParseError(Exception):
    """The response is not a well-formed, safe RSS/Atom/RDF document."""


def _text(node: ET.Element | None) -> str:
    return "".join(node.itertext()).strip() if node is not None else ""


def _first(entry: ET.Element, *tags: str) -> str:
    for tag in tags:
        value = _text(entry.find(tag))
        if value:
            return value
    return ""


def _atom_link(entry: ET.Element) -> str:
    fallback = ""
    for link in entry.findall(f"{ATOM}link"):
        href = (link.get("href") or "").strip()
        rel = link.get("rel") or "alternate"
        if href and rel == "alternate":
            return href
        fallback = fallback or href
    return fallback


def _is_image(node: ET.Element, *, medium: bool = False) -> bool:
    kind = (node.get("type") or "").strip().lower()
    return kind.startswith("image/") or (medium and (node.get("medium") or "").strip().lower() == "image")


def _image_refs(entry: ET.Element) -> list[ImageRef]:
    """Image enclosures of one entry (URLs only; the media policy decides later whether they may be fetched)."""
    urls: list[str] = []
    for node in entry.findall("enclosure"):
        if _is_image(node):
            urls.append((node.get("url") or "").strip())
    for node in entry.findall(f"{MEDIA}content"):
        if _is_image(node, medium=True):
            urls.append((node.get("url") or "").strip())
    for node in entry.findall(f"{ATOM}link"):
        if (node.get("rel") or "") == "enclosure" and _is_image(node):
            urls.append((node.get("href") or "").strip())
    return [ImageRef(url) for url in dict.fromkeys(u for u in urls if u)][:MAX_IMAGE_REFS]


def parse_feed(content: bytes) -> list[ReportObservation]:
    """Entries of an RSS 2.0, Atom or RDF document (in document order)."""
    try:
        root = fromstring(content)
    except DefusedXmlException:
        raise FeedParseError("the feed declares XML entities or a DTD, which are not allowed") from None
    except ET.ParseError:
        raise FeedParseError("the feed is not well-formed XML") from None
    out: list[ReportObservation] = []
    if root.tag == f"{ATOM}feed":
        for entry in root.findall(f"{ATOM}entry"):
            link = _atom_link(entry)
            out.append(
                ReportObservation(
                    external_id=_first(entry, f"{ATOM}id") or link or None,
                    url=link or None,
                    title=_first(entry, f"{ATOM}title"),
                    text=_first(entry, f"{ATOM}content", f"{ATOM}summary"),
                    published_at=parse_datetime(_first(entry, f"{ATOM}published", f"{ATOM}updated")),
                    media=_image_refs(entry),
                )
            )
        return out
    if root.tag == f"{RDF}RDF":
        for entry in root.findall(f"{RSS1}item"):
            link = _first(entry, f"{RSS1}link")
            out.append(
                ReportObservation(
                    external_id=(entry.get(f"{RDF}about") or "").strip() or link or None,
                    url=link or None,
                    title=_first(entry, f"{RSS1}title"),
                    text=_first(entry, f"{CONTENT}encoded", f"{RSS1}description"),
                    published_at=parse_datetime(_first(entry, f"{DC}date")),
                    media=_image_refs(entry),
                )
            )
        return out
    channel = root.find("channel") if root.tag == "rss" else None
    if channel is None:
        raise FeedParseError("the document is not an RSS 2.0, Atom or RDF feed")
    for entry in channel.findall("item"):
        link = _first(entry, "link")
        out.append(
            ReportObservation(
                external_id=_first(entry, "guid") or link or None,
                url=link or None,
                title=_first(entry, "title"),
                text=_first(entry, f"{CONTENT}encoded", "description"),
                published_at=parse_datetime(_first(entry, "pubDate", f"{DC}date")),
                media=_image_refs(entry),
            )
        )
    return out


@register_connector
class RssConnector:
    key: ClassVar[str] = "rss"
    requires_key: ClassVar[bool] = False

    def __init__(self, *, sleep: regional_fetch.Sleep | None = None, clock: regional_fetch.Clock | None = None):
        self._sleep = sleep
        self._clock = clock

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        config = ctx.source_config
        fetcher = make_fetcher(
            ctx, regional_fetch.config_hosts(config), check_robots=True, sleep=self._sleep, clock=self._clock
        )
        cursor = dict(ctx.cursor or {})
        response = await fetcher.get(
            str(config["url"]), etag=cursor.get("etag"), last_modified=cursor.get("last_modified"), accept=ACCEPT
        )
        if response is None or response.not_modified:
            yield Batch(cursor=cursor, fetched=0, stats=stats_of(fetcher))
            return
        entries = parse_feed(response.content)
        newest = parse_datetime(cursor.get("newest"))
        fresh = [e for e in entries if newest is None or e.published_at is None or e.published_at >= newest]
        limit = max_items(config)
        kept = fresh[:limit]
        dates = [e.published_at for e in entries if e.published_at is not None]
        new_cursor: dict[str, Any] = {
            "etag": response.etag,
            "last_modified": response.last_modified,
            "newest": max([*dates, *([newest] if newest else [])]).isoformat() if dates or newest else None,
            "checked_at": ctx.now.astimezone(dt.UTC).isoformat(),
        }
        yield Batch(
            reports=kept,
            cursor={k: v for k, v in new_cursor.items() if v is not None},
            fetched=len(entries),
            stats=stats_of(fetcher, skipped_old=len(entries) - len(fresh), over_cap=len(fresh) - len(kept)),
        )
