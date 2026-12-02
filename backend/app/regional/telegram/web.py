"""Parser of the public channel web preview ``https://t.me/s/<username>`` (selectolax / Lexbor).

A preview page lists about 20 posts, oldest first; ``?before=<id>`` returns the posts older than ``id``. Each post is
an element with ``data-post="<username>/<id>"`` (class ``tgme_widget_message``). Read from it, and only from it:

* the message id (from ``data-post``; the channel part must be the configured username, case-insensitively);
* the date (``datetime`` attribute of the ``time`` element inside ``.tgme_widget_message_date``);
* the text (inner HTML of ``.tgme_widget_message_text``; the sink turns it into plain text and masks it);
* a media presence flag (photo, video, document, voice, round video, sticker or album markup);
* the photo URLs (stage 5): the CSS ``background-image`` of each ``.tgme_widget_message_photo_wrap`` (single photos
  and album photos), kept only when https on Telegram's CDN (``cdn1``-``cdn5.telesco.pe``, see
  ``app.regional.media.policy``), at most 4. Video thumbnails and link-preview images are never read. The URLs are
  only fetched when media analysis is on; otherwise the report sink drops them.

Before anything is read, every element that identifies people or measures engagement is removed from the post:
author and signature (``tgme_widget_message_author``/``_from_author``/``_owner_name``/``_user``), the forwarded-from
block, replies (the quoted message and its author), views, reactions, inline buttons, link previews and comment
counters. The selectors follow the public t.me/s markup; they were not checked against a live page from this build
(the stage forbids contacting Telegram) and must be smoke-tested once by the owner (docs/STEP_BY_STEP.md).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from selectolax.lexbor import LexborHTMLParser, LexborNode

from app.regional.connectors.common import parse_datetime
from app.regional.media.policy import TELEGRAM_CDN_HOSTS, pick_urls
from app.regional.telegram.observe import TelegramPost

POST_SELECTOR = ".tgme_widget_message[data-post]"
TEXT_SELECTOR = ".tgme_widget_message_text"
DATE_SELECTOR = ".tgme_widget_message_date time[datetime]"
DROP_SELECTORS = (
    ".tgme_widget_message_user",
    ".tgme_widget_message_author",
    ".tgme_widget_message_owner_name",
    ".tgme_widget_message_from_author",
    ".tgme_widget_message_forwarded_from",
    ".tgme_widget_message_reply",
    ".tgme_widget_message_views",
    ".tgme_widget_message_reactions",
    ".tgme_widget_message_inline_keyboard",
    ".tgme_widget_message_link_preview",
    ".tgme_widget_message_comments",
    ".tgme_widget_message_service",
)
MEDIA_SELECTORS = (
    ".tgme_widget_message_photo_wrap",
    ".tgme_widget_message_video_player",
    ".tgme_widget_message_video_wrap",
    ".tgme_widget_message_document",
    ".tgme_widget_message_voice",
    ".tgme_widget_message_roundvideo_player",
    ".tgme_widget_message_sticker_wrap",
    ".tgme_widget_message_grouped_wrap",
)
PHOTO_SELECTOR = ".tgme_widget_message_photo_wrap[style]"
_DROP_TAGS = ["script", "style", "noscript", "template", "iframe", "svg"]
_POST_ID = re.compile(r"^([A-Za-z0-9_]{1,64})/([0-9]{1,12})$")
_BACKGROUND_URL = re.compile(r"background-image\s*:\s*url\(\s*(['\"]?)([^'\")\s]+)\1\s*\)", re.I)


@dataclass(frozen=True)
class WebPage:
    posts: list[TelegramPost]
    foreign: int = 0  # posts of another channel (e.g. a forwarded preview), skipped


def _remove(node: LexborNode, selectors: tuple[str, ...]) -> None:
    for selector in selectors:
        for found in node.css(selector):
            found.decompose()


def photo_urls(node: LexborNode) -> tuple[str, ...]:
    """The Telegram-CDN photo URLs of one post (at most 4, in page order)."""
    found = []
    for wrap in node.css(PHOTO_SELECTOR):
        match = _BACKGROUND_URL.search(wrap.attributes.get("style") or "")
        if match is not None:
            found.append(match.group(2))
    return tuple(pick_urls(found, TELEGRAM_CDN_HOSTS))


def parse_page(html: bytes, username: str) -> WebPage:
    """The posts of one preview page, sorted by id (ascending)."""
    tree = LexborHTMLParser(html.decode("utf-8", errors="replace"))
    tree.strip_tags(_DROP_TAGS)
    wanted = username.casefold()
    posts: dict[int, TelegramPost] = {}
    foreign = 0
    for node in tree.css(POST_SELECTOR):
        match = _POST_ID.match((node.attributes.get("data-post") or "").strip())
        if match is None:
            continue
        if match.group(1).casefold() != wanted:
            foreign += 1
            continue
        message_id = int(match.group(2))
        _remove(node, DROP_SELECTORS)
        has_media = any(node.css_first(selector) is not None for selector in MEDIA_SELECTORS)
        text_node = node.css_first(TEXT_SELECTOR)
        text = text_node.inner_html if text_node is not None else ""
        date_node = node.css_first(DATE_SELECTOR)
        date = parse_datetime(date_node.attributes.get("datetime")) if date_node is not None else None
        posts[message_id] = TelegramPost(
            message_id=message_id, date=date, text=text or "", has_media=has_media, image_urls=photo_urls(node)
        )
    return WebPage(posts=[posts[i] for i in sorted(posts)], foreign=foreign)
