"""``telegram_web`` connector: a public channel's web preview ``https://t.me/s/<username>`` (no account, no session).

Requests go through ``app.regional.fetch`` pinned to the single host ``t.me`` (https only, same-host redirects,
size cap, per-host spacing and the generic robots.txt handling: t.me answers 404 for robots.txt, which counts as
allowed). The page is parsed by ``app.regional.telegram.web`` and every post becomes an observation through
``app.regional.telegram.observe`` (the data-minimisation boundary).

Cursor ``{"min_id": <newest message id seen>}``. Only the first run (no cursor) pages back with ``?before=<id>``,
until 100 posts or 6 pages; later runs read the first page and keep posts newer than the cursor. At most 100 posts per
run. Posts without text (media only) are skipped (counted as ``empty_posts``).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import ClassVar

from app.feeds.base import Batch, FeedContext, register_connector
from app.regional import fetch as regional_fetch
from app.regional.connectors.common import make_fetcher, stats_of
from app.regional.telegram.observe import TelegramPost, build_observation
from app.regional.telegram.web import parse_page

HOST = "t.me"
MAX_POSTS = 100
MAX_PAGES = 6


def preview_url(username: str) -> str:
    return f"https://{HOST}/s/{username}"


def keep(posts: dict[int, TelegramPost], min_id: int) -> tuple[list[TelegramPost], int]:
    """The newest ``MAX_POSTS`` posts above ``min_id`` (ascending) and how many text-less posts were dropped."""
    fresh = [posts[i] for i in sorted(posts) if i > min_id][-MAX_POSTS:]
    with_text = [p for p in fresh if p.text.strip()]
    return with_text, len(fresh) - len(with_text)


@register_connector
class TelegramWebConnector:
    key: ClassVar[str] = "telegram_web"
    requires_key: ClassVar[bool] = False

    def __init__(self, *, sleep: regional_fetch.Sleep | None = None, clock: regional_fetch.Clock | None = None):
        self._sleep = sleep
        self._clock = clock

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        username = str(ctx.source_config.get("username") or "")
        if not username:
            raise regional_fetch.FetchPolicyError("the telegram_web source has no username")
        cursor = dict(ctx.cursor or {})
        min_id = int(cursor.get("min_id") or 0)
        fetcher = make_fetcher(ctx, frozenset({HOST}), check_robots=True, sleep=self._sleep, clock=self._clock)
        url = preview_url(username)
        response = await fetcher.get(url, accept="text/html")
        if response is None:
            yield Batch(cursor=cursor, fetched=0, stats=stats_of(fetcher))
            return
        page = parse_page(response.content, username)
        posts = {p.message_id: p for p in page.posts}
        foreign = page.foreign
        pages = 1
        if not min_id:  # first run: page back with ?before= until 100 posts
            oldest = min(posts, default=0)
            while oldest > 1 and len(posts) < MAX_POSTS and pages < MAX_PAGES:
                older = await fetcher.get(url, params={"before": str(oldest)}, accept="text/html")
                pages += 1
                if older is None:
                    break
                parsed = parse_page(older.content, username)
                foreign += parsed.foreign
                new = [p for p in parsed.posts if p.message_id < oldest]
                if not new:
                    break
                posts.update((p.message_id, p) for p in new)
                oldest = min(posts)
        fresh, empty = keep(posts, min_id)
        newest = max([min_id, *posts])
        yield Batch(
            reports=[build_observation(username, post) for post in fresh],
            cursor={"min_id": newest},
            fetched=len(posts),
            stats=stats_of(fetcher, pages=pages, empty_posts=empty, foreign_posts=foreign),
        )
