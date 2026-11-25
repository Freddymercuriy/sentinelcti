"""ATT&CK technique validation against the ``attack_techniques`` catalogue (synced weekly from MITRE).

While the catalogue is empty (first deploy, sync not run yet) only the id format is checked, so alerts are
not stripped of tags just because the sync has not happened.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.attack_map import is_technique_id
from app.models import AttackTechnique


async def _known(session: AsyncSession, ids: list[str]) -> set[str] | None:
    """Ids present in the catalogue, or ``None`` when the catalogue is empty."""
    found = set((await session.execute(select(AttackTechnique.id).where(AttackTechnique.id.in_(ids)))).scalars())
    if found:
        return found
    if await session.scalar(select(AttackTechnique.id).limit(1)) is None:
        return None
    return set()


async def keep_known(session: AsyncSession, techniques: Mapping[str, str]) -> dict[str, str]:
    """Filter ``{technique id: provenance}`` down to well-formed ids that exist in the catalogue."""
    wellformed = {t: s for t, s in techniques.items() if is_technique_id(t)}
    if not wellformed:
        return {}
    known = await _known(session, list(wellformed))
    return wellformed if known is None else {t: s for t, s in wellformed.items() if t in known}


async def unknown_techniques(session: AsyncSession, ids: Iterable[str]) -> list[str]:
    """Submitted ids that are malformed or (once synced) missing from the catalogue, in input order."""
    ids = list(dict.fromkeys(ids))
    malformed = [t for t in ids if not is_technique_id(t)]
    wellformed = [t for t in ids if is_technique_id(t)]
    known = await _known(session, wellformed) if wellformed else None
    missing = [] if known is None else [t for t in wellformed if t not in known]
    return [t for t in ids if t in set(malformed) | set(missing)]
