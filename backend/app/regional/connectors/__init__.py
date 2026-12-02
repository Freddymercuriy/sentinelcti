"""Module 8 feed plugins. ``app.feeds.base.load_plugins()`` imports this package, which registers the ``report`` sink
and the open-web connectors (stage 2): ``rss``, ``html``, ``gdelt`` and ``ransomwarelive``. Every request they make
goes through ``app.regional.fetch`` (host pinning, robots.txt, per-host spacing, byte caps, same-host redirects).
Telegram and onion connectors arrive in later stages; enabling such a source answers ``409 connector_unavailable``.
"""

from app.regional import sink
from app.regional.connectors import gdelt, html, ransomwarelive, rss

__all__ = ["gdelt", "html", "ransomwarelive", "rss", "sink"]
