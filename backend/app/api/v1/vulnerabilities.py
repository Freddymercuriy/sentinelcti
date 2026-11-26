"""Vulnerabilities: CVE catalogue (NVD + CISA KEV), asset matches and their triage (docs/API.md)."""

from __future__ import annotations

import datetime as dt
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.api.pagination import Cursor, Limit, Page, decode_cursor, encode_cursor
from app.db import get_session
from app.models import Vulnerability, VulnerabilityMatch
from app.security.deps import require
from app.security.rbac import Principal
from app.vulns.schemas import VulnSummary

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


def _open_matches() -> Any:
    return (
        select(func.count())
        .select_from(VulnerabilityMatch)
        .where(VulnerabilityMatch.cve_id == Vulnerability.cve_id, VulnerabilityMatch.status == "open")
        .correlate(Vulnerability)
        .scalar_subquery()
    )


def _keyset(cursor: dict[str, Any] | None) -> ColumnElement[bool] | None:
    """``ORDER BY last_modified DESC NULLS LAST, cve_id DESC``; cursor = ``{"lm": iso | null, "id": cve_id}``."""
    if cursor is None:
        return None
    try:
        cve_id = cursor["id"]
        raw = cursor["lm"]
        last_modified = dt.datetime.fromisoformat(raw) if raw is not None else None
        if not isinstance(cve_id, str):
            raise TypeError("id must be a string")
    except (KeyError, TypeError, ValueError):
        raise ApiError(422, "invalid_cursor", "Invalid pagination cursor") from None
    if last_modified is None:
        return and_(Vulnerability.last_modified.is_(None), Vulnerability.cve_id < cve_id)
    return or_(
        Vulnerability.last_modified < last_modified,
        and_(Vulnerability.last_modified == last_modified, Vulnerability.cve_id < cve_id),
        Vulnerability.last_modified.is_(None),
    )


def _cursor(row: Vulnerability) -> str:
    return encode_cursor({"lm": row.last_modified.isoformat() if row.last_modified else None, "id": row.cve_id})


@router.get("", response_model=Page[VulnSummary])
async def list_vulnerabilities(
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("vulns:read")),
) -> Page[VulnSummary]:
    stmt = (
        select(Vulnerability, _open_matches().label("open_matches"))
        .order_by(Vulnerability.last_modified.desc().nulls_last(), Vulnerability.cve_id.desc())
        .limit(limit + 1)
    )
    keyset = _keyset(decode_cursor(cursor))
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = list((await session.execute(stmt)).all())
    next_cursor = _cursor(rows[limit - 1][0]) if len(rows) > limit else None
    return Page(items=[VulnSummary.from_model(row, count) for row, count in rows[:limit]], next_cursor=next_cursor)
