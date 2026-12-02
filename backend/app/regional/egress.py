"""FQDN allowlist for the production egress proxy (``python -m app.cli egress-allowlist``).

The regional connectors fetch only from pinned hosts (``app.regional.fetch``): the hosts of a source's ``config``
URLs plus its optional ``allowed_hosts``, or the fixed API host of an API connector. In production all of that
traffic leaves through the FQDN-allowlisting Squid proxy (ARCHITECTURE §4.5), so the proxy's list must hold
exactly those hosts. This module derives it from the **enabled** regional sources only (least privilege): the
hosts of their config URLs, and the fixed host of an API connector (GDELT, ransomware.live, ``t.me`` for
``telegram_web``) only while an enabled source uses that connector. MTProto (``telegram_mtproto``) is not HTTP and
cannot pass an FQDN proxy: Telegram data centres are reached by IP, so ``egress_comments`` returns a comment line
for the operator (a NetworkPolicy/firewall rule with Telegram's published IP ranges is needed; ARCHITECTURE §4.5).
An enabled ``telegram`` notification channel (alerts or the stage 3 publications) adds the Bot API host
``api.telegram.org``. While image analysis is on (stage 5, ``regional_settings.media.enabled``) an enabled
``telegram_web`` source adds Telegram's CDN hosts ``cdn1``-``cdn5.telesco.pe`` (the media worker fetches post photos
there); images of ``rss``/``html`` sources come from their config and ``allowed_hosts`` hosts, which are listed
anyway. Disabled sources contribute nothing.

``.onion`` hosts are never listed: onion sources (stage 6) are read only by the darkweb worker through the ``tor``
service, whose egress is separate (Tor relays on the internet; its own NetworkPolicy, not this proxy). The darkweb
worker itself may reach nothing but ``tor:9050`` and the data stores. While an onion source is enabled,
``egress_comments`` says so in a comment line, so an operator does not look for its host in the list.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import FeedSource, NotificationChannel, RegionalSettings
from app.outputs.channels.telegram import API_BASE as TELEGRAM_BOT_API
from app.regional.connectors import gdelt, ransomwarelive, telegram_web
from app.regional.fetch import config_hosts
from app.regional.media.policy import TELEGRAM_CDN_HOSTS, media_enabled

API_HOSTS = {"gdelt": gdelt.API_HOST, "ransomwarelive": ransomwarelive.API_HOST, "telegram_web": telegram_web.HOST}
STATIC_HOSTS = frozenset(API_HOSTS.values())
URL_KEYS = ("url", "base_url")
TELEGRAM_BOT_HOST = TELEGRAM_BOT_API.removeprefix("https://")


async def egress_hosts(session: AsyncSession) -> list[str]:
    """Sorted, de-duplicated host names the enabled regional sources may reach (config URLs and API hosts)."""
    hosts: set[str] = set()
    rows = await session.execute(
        select(FeedSource.connector, FeedSource.config).where(
            FeedSource.module == "regional", FeedSource.enabled.is_(True)
        )
    )
    connectors: set[str] = set()
    for connector, config in rows.all():
        connectors.add(connector)
        if connector in API_HOSTS:
            hosts.add(API_HOSTS[connector])
        hosts.update(config_hosts(dict(config or {}), URL_KEYS))
    if "telegram_web" in connectors and media_enabled(await session.get(RegionalSettings, 1)):
        hosts.update(TELEGRAM_CDN_HOSTS)
    bot = await session.scalar(
        select(NotificationChannel.id)
        .where(NotificationChannel.type == "telegram", NotificationChannel.enabled.is_(True))
        .limit(1)
    )
    if bot is not None:
        hosts.add(TELEGRAM_BOT_HOST)
    return sorted(h for h in hosts if not h.endswith(".onion"))


MTPROTO_COMMENT = (
    "# telegram_mtproto: MTProto connects to Telegram data centres by IP address, not FQDN; allow Telegram's "
    "published IP ranges in a firewall/NetworkPolicy for the telegram-reader instead (ARCHITECTURE 4.5)"
)


ONION_COMMENT = (
    "# onion: onion sources are read only by the darkweb worker through the tor service (Tor egress has its own "
    "NetworkPolicy); their hosts never go through this proxy and are not listed (ARCHITECTURE 4.5)"
)


async def egress_comments(session: AsyncSession) -> list[str]:
    """Comment lines for egress that an FQDN list cannot express (enabled MTProto or onion sources)."""
    rows = await session.scalars(
        select(FeedSource.connector)
        .where(
            FeedSource.module == "regional",
            FeedSource.enabled.is_(True),
            FeedSource.connector.in_(("telegram_mtproto", "onion")),
        )
        .distinct()
    )
    connectors = set(rows)
    return [
        comment
        for connector, comment in (("telegram_mtproto", MTPROTO_COMMENT), ("onion", ONION_COMMENT))
        if connector in connectors
    ]
