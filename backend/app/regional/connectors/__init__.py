"""Module 8 feed plugins. ``app.feeds.base.load_plugins()`` imports this package, which registers the ``report`` sink,
the open-web connectors (stage 2: ``rss``, ``html``, ``gdelt``, ``ransomwarelive``) and the Telegram readers (stage 4:
``telegram_web``, ``telegram_mtproto``). Every web request goes through ``app.regional.fetch`` (host pinning,
robots.txt, per-host spacing, byte caps, same-host redirects); MTProto goes through the guarded, read-only Telethon
client (``app.regional.telegram``). The onion connector arrives in a later stage; enabling such a source answers
``409 connector_unavailable``.
"""

from app.regional import sink
from app.regional.connectors import gdelt, html, ransomwarelive, rss, telegram_mtproto, telegram_web

__all__ = ["gdelt", "html", "ransomwarelive", "rss", "sink", "telegram_mtproto", "telegram_web"]
