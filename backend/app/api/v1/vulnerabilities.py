"""Vulnerabilities: CVE catalogue (NVD + CISA KEV), asset matches and their triage (docs/API.md)."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query
from sqlalchemy import ColumnElement, and_, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.api.pagination import Cursor, Limit, Page, decode_cursor, encode_cursor, escape_like
from app.core import audit
from app.core.risk import score_vulnerability
from app.db import get_session
from app.models import Asset, Vulnerability, VulnerabilityMatch, utcnow
from app.security.deps import require
from app.security.rbac import Principal
from app.vulns.schemas import MatchOut, MatchUpdate, Severity, VulnDetail, VulnStats, VulnSummary

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])

KEV_RECENT_DAYS = 7
CveId = Annotated[str, Path(min_length=9, max_length=32, pattern=r"^[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,}$")]


def _open_matches() -> Any:
    return (
        select(func.count())
        .select_from(VulnerabilityMatch)
        .where(VulnerabilityMatch.cve_id == Vulnerability.cve_id, VulnerabilityMatch.status == "open")
        .correlate(Vulnerability)
        .scalar_subquery()
    )


def _has_open_match() -> Any:
    return exists().where(VulnerabilityMatch.cve_id == Vulnerability.cve_id, VulnerabilityMatch.status == "open")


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
    q: str | None = Query(default=None, min_length=1, max_length=100, description="CVE id or description text"),
    kev: bool | None = None,
    min_cvss: float | None = Query(default=None, ge=0, le=10),
    severity: list[Severity] | None = Query(default=None, description="Repeatable"),
    matched: bool | None = Query(default=None, description="Has (true) / has no (false) open asset match"),
    added_after: dt.date | None = Query(default=None, description="Listed in KEV on or after this date"),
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
    if q:
        pattern = f"%{escape_like(q)}%"
        stmt = stmt.where(
            or_(Vulnerability.cve_id.ilike(pattern, escape="\\"), Vulnerability.description.ilike(pattern, escape="\\"))
        )
    if kev is not None:
        stmt = stmt.where(Vulnerability.kev.is_(kev))
    if min_cvss is not None:
        stmt = stmt.where(Vulnerability.cvss_score >= min_cvss)
    if severity:
        stmt = stmt.where(Vulnerability.cvss_severity.in_(severity))
    if matched is not None:
        stmt = stmt.where(_has_open_match() if matched else ~_has_open_match())
    if added_after is not None:
        stmt = stmt.where(Vulnerability.kev_date_added >= added_after)
    keyset = _keyset(decode_cursor(cursor))
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = list((await session.execute(stmt)).all())
    next_cursor = _cursor(rows[limit - 1][0]) if len(rows) > limit else None
    return Page(items=[VulnSummary.from_model(row, count) for row, count in rows[:limit]], next_cursor=next_cursor)


@router.get("/stats", response_model=VulnStats)
async def vulnerability_stats(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("vulns:read")),
) -> VulnStats:
    recent = utcnow().date() - dt.timedelta(days=KEV_RECENT_DAYS)
    kev_total, kev_recent = (
        await session.execute(
            select(
                func.count().filter(Vulnerability.kev.is_(True)),
                func.count().filter(Vulnerability.kev.is_(True), Vulnerability.kev_date_added > recent),
            )
        )
    ).one()
    open_rows = (
        await session.execute(
            select(Vulnerability.cvss_score, Vulnerability.kev, Vulnerability.kev_ransomware, Asset.criticality)
            .select_from(VulnerabilityMatch)
            .join(Vulnerability, Vulnerability.cve_id == VulnerabilityMatch.cve_id)
            .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
            .where(VulnerabilityMatch.status == "open")
        )
    ).all()
    critical = sum(
        1
        for cvss, kev, ransomware, criticality in open_rows
        if score_vulnerability(
            cvss=float(cvss) if cvss is not None else None,
            criticality=criticality,
            kev=bool(kev),
            ransomware_known=ransomware == "Known",
        ).severity
        == "critical"
    )
    return VulnStats(
        kev_total=kev_total, kev_added_7d=kev_recent, open_matches=len(open_rows), critical_open_matches=critical
    )


def _match_out(match: VulnerabilityMatch, asset: Asset) -> MatchOut:
    return MatchOut(
        id=match.id,
        asset_id=match.asset_id,
        asset_value=asset.value,
        asset_type=asset.type,
        criticality=asset.criticality,
        match_type=match.match_type,
        matched_on=match.matched_on,
        status=match.status,
        first_matched_at=match.first_matched_at,
    )


async def _get_vulnerability(session: AsyncSession, cve_id: str) -> Vulnerability:
    row = await session.get(Vulnerability, cve_id.upper())
    if row is None:
        raise ApiError(404, "not_found", "Vulnerability not found")
    return row


@router.get("/{cve_id}", response_model=VulnDetail)
async def get_vulnerability(
    cve_id: CveId,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("vulns:read")),
) -> VulnDetail:
    row = await _get_vulnerability(session, cve_id)
    matches = (
        await session.execute(
            select(VulnerabilityMatch, Asset)
            .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
            .where(VulnerabilityMatch.cve_id == row.cve_id)
            .order_by(Asset.criticality.desc(), VulnerabilityMatch.first_matched_at, VulnerabilityMatch.id)
        )
    ).all()
    return VulnDetail.from_row(row, [_match_out(match, asset) for match, asset in matches])


@router.patch("/{cve_id}/matches/{match_id}", response_model=MatchOut)
async def update_match(
    cve_id: CveId,
    match_id: uuid.UUID,
    body: MatchUpdate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("vulns:write")),
) -> MatchOut:
    found = (
        await session.execute(
            select(VulnerabilityMatch, Asset)
            .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
            .where(VulnerabilityMatch.id == match_id, VulnerabilityMatch.cve_id == cve_id.upper())
            .with_for_update(of=VulnerabilityMatch)
        )
    ).one_or_none()
    if found is None:
        raise ApiError(404, "not_found", "Match not found")
    match, asset = found
    previous = match.status
    match.status = body.status
    await audit.record(
        session,
        action="vuln_match.update",
        actor=principal,
        target_type="vulnerability_match",
        target_id=str(match.id),
        details={
            "cve_id": match.cve_id,
            "asset_id": str(match.asset_id),
            "status": {"from": previous, "to": body.status},
        },
    )
    await session.commit()
    return _match_out(match, asset)
