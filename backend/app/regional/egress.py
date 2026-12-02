"""FQDN allowlist for the production egress proxy (``python -m app.cli egress-allowlist``).

The regional connectors fetch only from pinned hosts (``app.regional.fetch``): the hosts of a source's ``config``
URLs plus its optional ``allowed_hosts``, or the fixed API host of an API connector. In production all of that
traffic leaves through the FQDN-allowlisting Squid proxy (ARCHITECTURE §4.5), so the proxy's list must hold
exactly those hosts. This module derives it from the **enabled** regional sources only (least privilege): the
hosts of their config URLs, and the fixed API host of an API connector (GDELT, ransomware.live) only while an
enabled source uses that connector. Disabled sources contribute nothing; ``.onion`` hosts never go through the
egress proxy (Tor is a separate, not yet built path) and are left out.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import FeedSource
from app.regional.connectors import gdelt, ransomwarelive
from app.regional.fetch import config_hosts

API_HOSTS = {"gdelt": gdelt.API_HOST, "ransomwarelive": ransomwarelive.API_HOST}
STATIC_HOSTS = frozenset(API_HOSTS.values())
URL_KEYS = ("url", "base_url")


async def egress_hosts(session: AsyncSession) -> list[str]:
    """Sorted, de-duplicated host names the enabled regional sources may reach (config URLs and API hosts)."""
    hosts: set[str] = set()
    rows = await session.execute(
        select(FeedSource.connector, FeedSource.config).where(
            FeedSource.module == "regional", FeedSource.enabled.is_(True)
        )
    )
    for connector, config in rows.all():
        if connector in API_HOSTS:
            hosts.add(API_HOSTS[connector])
        hosts.update(config_hosts(dict(config or {}), URL_KEYS))
    return sorted(h for h in hosts if not h.endswith(".onion"))
