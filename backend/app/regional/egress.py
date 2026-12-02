"""FQDN allowlist for the production egress proxy (``python -m app.cli egress-allowlist``).

The regional connectors fetch only from pinned hosts (``app.regional.fetch``): the hosts of a source's ``config``
URLs plus its optional ``allowed_hosts``, or the fixed API host of an API connector. In production all of that
traffic leaves through the FQDN-allowlisting Squid proxy (ARCHITECTURE §4.5), so the proxy's list must hold
exactly those hosts. This module derives it from the **enabled** regional sources, plus the static API hosts
of the GDELT and ransomware.live connectors. Disabled sources contribute nothing; ``.onion`` hosts never go
through the egress proxy (Tor is a separate, not yet built path) and are left out.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import FeedSource
from app.regional.connectors import gdelt, ransomwarelive
from app.regional.fetch import config_hosts

STATIC_HOSTS = frozenset({gdelt.API_HOST, ransomwarelive.API_HOST})
URL_KEYS = ("url", "base_url")


async def egress_hosts(session: AsyncSession) -> list[str]:
    """Sorted, de-duplicated host names the enabled regional sources may reach, plus the static API hosts."""
    hosts: set[str] = set(STATIC_HOSTS)
    rows = await session.execute(
        select(FeedSource.config).where(FeedSource.module == "regional", FeedSource.enabled.is_(True))
    )
    for config in rows.scalars():
        hosts.update(config_hosts(dict(config or {}), URL_KEYS))
    return sorted(h for h in hosts if not h.endswith(".onion"))
