"""Onion listings (Module 8, stage 6): passive reading of leak-site listing pages over Tor.

* ``client``: the Tor-only HTTP client (v3 onion hosts and listed paths only, SOCKS5 with remote name resolution,
  no clearnet fallback, text/html <= 2 MB, no redirects, no cookies).
* ``check``: ``python -m app.regional.darkweb.check`` (``make darkweb-check``), run inside the darkweb worker to show
  that it has no clearnet path: no direct TCP, no DNS, and Tor refuses clearnet hosts.

The connector itself, with the CSS-selector listing parser (selectolax), is ``app.regional.connectors.onion``; its
runs go to ``sentinel.darkweb.pull`` on the ``darkweb`` queue, which only the darkweb worker consumes (compose
profile ``darkweb``; Kubernetes ``darkweb-worker``). Onion addresses are entered by the owner only; nothing here
searches for, derives or seeds one.

This module imports nothing: the feed scheduler (``app.feeds.tasks``) and the regional tasks both read the two
constants below, and the Celery app imports every ``tasks`` module while it starts.
"""

# Connectors whose runs go to the darkweb worker only (never to the regional or default workers).
DARKWEB_CONNECTORS = frozenset({"onion"})
# Redis marker of a darkweb pull that waits in the queue (``app.feeds.tasks.enqueue_darkweb_pull``).
PENDING_PREFIX = "darkweb:queued:"
