"""KEV backfill (``sentinel.feeds.nvd_backfill_kev``).

CVEs that first arrive through the CISA KEV catalogue carry no CVSS, dates or CPE data, and the incremental NVD
pull only sees CVEs that NVD modified recently. The backfill fetches up to ``BACKFILL_LIMIT`` such CVEs per run
by ``cveId=`` (newest KEV additions first) as an *auxiliary* NVD run: same lock, lawful basis, pacing, parser
and sink, but the NVD cursor, schedule and health counters stay untouched.

Candidates are KEV CVEs without a CVSS score that NVD never sent (``last_modified`` is NULL). Once NVD has sent
a CVE, later scoring reaches us through the incremental pull (NVD bumps ``lastModified``), so a CVE that NVD
has not scored yet is not re-fetched on every run.
"""

from __future__ import annotations

import asyncio
import datetime as dt
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_sessionmaker
from app.feeds.runner import RunOutcome, run_feed
from app.models import Vulnerability
from app.vulns.common import Sleep
from app.vulns.nvd import NvdCveLookup

if TYPE_CHECKING:
    import httpx

BACKFILL_LIMIT = 50


async def backfill_candidates(session: AsyncSession, limit: int = BACKFILL_LIMIT) -> list[str]:
    query = (
        select(Vulnerability.cve_id)
        .where(Vulnerability.kev.is_(True), Vulnerability.cvss_score.is_(None), Vulnerability.last_modified.is_(None))
        .order_by(Vulnerability.kev_date_added.desc().nulls_last(), Vulnerability.cve_id)
        .limit(limit)
    )
    return list((await session.execute(query)).scalars())


async def backfill_kev(
    *,
    limit: int = BACKFILL_LIMIT,
    client: httpx.AsyncClient | None = None,
    now: dt.datetime | None = None,
    sleep: Sleep = asyncio.sleep,
) -> RunOutcome | None:
    """Run one backfill pass; ``None`` when there is nothing to fetch."""
    async with get_sessionmaker()() as session:
        cve_ids = await backfill_candidates(session, limit)
    if not cve_ids:
        return None
    return await run_feed("nvd", connector=NvdCveLookup(cve_ids, sleep=sleep), client=client, now=now)
