"""Module 8 (Central Asia threat feed): source registry, candidates, dictionary, items and settings.

See docs/API.md, "Regional threat feed (Module 8)". Every state change is audited in the same transaction. Item
responses carry masked fields only; ``POST /dictionary/test`` stores and logs nothing.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, Response
from sqlalchemy import Select, String, cast, func, or_, select, tuple_
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.api.pagination import (
    Cursor,
    Limit,
    Page,
    created_cursor,
    created_keyset,
    decode_cursor,
    encode_cursor,
    escape_like,
)
from app.core import audit
from app.db import get_session
from app.feeds.base import connector_available
from app.feeds.schemas import FeedRunOut
from app.feeds.status import configured_integrations, feed_status, has_key
from app.models import (
    FeedRun,
    FeedSource,
    RegionalDictionaryTerm,
    RegionalItem,
    RegionalSourceCandidate,
    RegionalSourceProfile,
    utcnow,
)
from app.models.intel import SOURCE_KEY_PATTERN
from app.regional import dictionary, registry
from app.regional.schemas import (
    CandidateApprove,
    CandidateOut,
    CandidateReject,
    CandidateStatus,
    Country,
    DictionaryMatchOut,
    DictionaryTestIn,
    DictionaryTestOut,
    ItemOut,
    ItemStatus,
    LlmSettingsOut,
    RegionalSourceOut,
    SettingsIn,
    SettingsOut,
    SourceCreate,
    SourceProfileOut,
    SourceUpdate,
    TermCreate,
    TermKind,
    TermOut,
    TermUpdate,
)
from app.regional.seeds import SEEDED_TERM_IDS
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/regional", tags=["regional"])

SourceKeyPath = Annotated[str, Path(min_length=1, max_length=48, pattern=SOURCE_KEY_PATTERN)]


def _user_id(principal: Principal) -> uuid.UUID:
    if principal.user_id is None:
        raise ApiError(403, "forbidden", "This action needs a user account")
    return principal.user_id


# --------------------------------------------------------------------------- sources


async def _latest_runs(session: AsyncSession, source_ids: list[uuid.UUID]) -> dict[uuid.UUID, FeedRun]:
    if not source_ids:
        return {}
    rows = await session.execute(
        select(FeedRun)
        .where(FeedRun.source_id.in_(source_ids))
        .ext(distinct_on(FeedRun.source_id))
        .order_by(FeedRun.source_id, FeedRun.started_at.desc(), FeedRun.id.desc())
    )
    return {run.source_id: run for run in rows.scalars()}


async def _configured(session: AsyncSession, sources: list[FeedSource]) -> set[str]:
    names = sorted({s.integration_name for s in sources if s.requires_key and s.integration_name})
    return await configured_integrations(session, names) if names else set()


def _source_out(
    source: FeedSource, profile: RegionalSourceProfile | None, last_run: FeedRun | None, configured: set[str]
) -> RegionalSourceOut:
    key_present = has_key(source, configured)
    return RegionalSourceOut(
        key=source.key,
        name=source.name,
        connector=source.connector,
        connector_available=connector_available(source.connector),
        enabled=source.enabled,
        status=feed_status(source, has_key=key_present),
        requires_key=source.requires_key,
        integration_name=source.integration_name,
        has_key=key_present,
        reliability=source.reliability,
        interval_seconds=source.interval_seconds,
        config=dict(source.config or {}),
        lawful_basis=source.lawful_basis,
        purpose=source.purpose,
        lia_ref=source.lia_ref,
        last_run_at=source.last_run_at,
        last_success_at=source.last_success_at,
        consecutive_failures=source.consecutive_failures,
        profile=SourceProfileOut.model_validate(profile) if profile is not None else None,
        last_run=FeedRunOut.model_validate(last_run) if last_run is not None else None,
    )


async def _describe_one(session: AsyncSession, source: FeedSource) -> RegionalSourceOut:
    profile = await session.get(RegionalSourceProfile, source.id)
    runs = await _latest_runs(session, [source.id])
    return _source_out(source, profile, runs.get(source.id), await _configured(session, [source]))


@router.get("/sources", response_model=list[RegionalSourceOut])
async def list_sources(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:read")),
) -> list[RegionalSourceOut]:
    rows = (
        await session.execute(
            select(FeedSource, RegionalSourceProfile)
            .outerjoin(RegionalSourceProfile, RegionalSourceProfile.source_id == FeedSource.id)
            .where(FeedSource.module == "regional")
            .order_by(func.lower(FeedSource.name), FeedSource.key)
        )
    ).all()
    runs = await _latest_runs(session, [source.id for source, _ in rows])
    configured = await _configured(session, [source for source, _ in rows])
    return [_source_out(source, profile, runs.get(source.id), configured) for source, profile in rows]


@router.post("/sources", status_code=201, response_model=RegionalSourceOut)
async def create_source(
    body: SourceCreate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> RegionalSourceOut:
    source, profile = await registry.create_source(session, approved_by=_user_id(principal), **body.model_dump())
    await audit.record(
        session,
        action="regional.source.create",
        actor=principal,
        target_type="feed_source",
        target_id=source.key,
        details={
            "connector": source.connector,
            "config": source.config,
            "reliability": source.reliability,
            "publication_policy": profile.publication_policy,
            "legal_ref": profile.legal_ref,
            "lia_ref": source.lia_ref,
        },
    )
    await session.commit()
    return _source_out(source, profile, None, await _configured(session, [source]))


@router.patch("/sources/{key}", response_model=RegionalSourceOut)
async def update_source(
    key: SourceKeyPath,
    body: SourceUpdate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> RegionalSourceOut:
    source, profile = await registry.get_regional_source(session, key)
    changes = body.model_dump(exclude_unset=True)
    for field in ("name", "reliability", "source_type", "legal_ref", "publication_policy", "interval_seconds"):
        if field in changes and changes[field] is None:
            raise ApiError(422, "validation_error", f"{field} cannot be null")
    diff = await registry.update_source(session, source, profile, changes)
    if diff:
        await audit.record(
            session,
            action="regional.source.update",
            actor=principal,
            target_type="feed_source",
            target_id=key,
            details={"changes": diff},
        )
    await session.commit()
    return await _describe_one(session, source)


async def _set_enabled(session: AsyncSession, principal: Principal, key: str, enabled: bool) -> RegionalSourceOut:
    source, _ = await registry.get_regional_source(session, key)
    if enabled and not connector_available(source.connector):
        raise ApiError(409, "connector_unavailable", "This source's connector is not available in this release")
    if enabled:
        registry.ensure_runnable(source.connector, dict(source.config or {}))
    if source.enabled != enabled:
        source.enabled = enabled
        await audit.record(
            session,
            action="regional.source.enable" if enabled else "regional.source.disable",
            actor=principal,
            target_type="feed_source",
            target_id=key,
            details={"connector": source.connector},
        )
    await session.commit()
    return await _describe_one(session, source)


@router.post("/sources/{key}/enable", response_model=RegionalSourceOut)
async def enable_source(
    key: SourceKeyPath,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> RegionalSourceOut:
    return await _set_enabled(session, principal, key, True)


@router.post("/sources/{key}/disable", response_model=RegionalSourceOut)
async def disable_source(
    key: SourceKeyPath,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> RegionalSourceOut:
    return await _set_enabled(session, principal, key, False)


# --------------------------------------------------------------------------- candidates


async def _candidate_out(session: AsyncSession, candidate: RegionalSourceCandidate) -> CandidateOut:
    out = CandidateOut.model_validate(candidate)
    if candidate.source_id is not None:
        out.source_key = await session.scalar(select(FeedSource.key).where(FeedSource.id == candidate.source_id))
    return out


@router.get("/candidates", response_model=list[CandidateOut])
async def list_candidates(
    status: CandidateStatus | None = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:read")),
) -> list[CandidateOut]:
    stmt = (
        select(RegionalSourceCandidate, FeedSource.key)
        .outerjoin(FeedSource, FeedSource.id == RegionalSourceCandidate.source_id)
        .order_by(func.lower(RegionalSourceCandidate.name), RegionalSourceCandidate.key)
    )
    if status is not None:
        stmt = stmt.where(RegionalSourceCandidate.status == status)
    out = []
    for candidate, source_key in (await session.execute(stmt)).all():
        item = CandidateOut.model_validate(candidate)
        item.source_key = source_key
        out.append(item)
    return out


@router.post("/candidates/{candidate_id}/approve", response_model=CandidateOut)
async def approve_candidate(
    candidate_id: uuid.UUID,
    body: CandidateApprove,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> CandidateOut:
    candidate = await registry.get_candidate(session, candidate_id)
    registry.ensure_proposed(candidate)
    reliability = body.reliability or candidate.suggested_reliability
    source, profile = await registry.create_source(
        session,
        approved_by=_user_id(principal),
        key=body.key or candidate.key,
        name=body.name or candidate.name,
        connector=candidate.connector,
        config=body.config if body.config is not None else registry.candidate_config(candidate),
        reliability=reliability,
        source_type=candidate.source_type,
        legal_ref=body.legal_ref,
        country_focus=list(candidate.country_focus or []),
        language=candidate.language,
        publication_policy=body.publication_policy,
        interval_seconds=body.interval_seconds or 3600,
        lia_ref=body.lia_ref,
    )
    candidate.status = "approved"
    candidate.source_id = source.id
    candidate.decided_by = principal.user_id
    candidate.decided_at = utcnow()
    await audit.record(
        session,
        action="regional.candidate.approve",
        actor=principal,
        target_type="regional_candidate",
        target_id=str(candidate.id),
        details={
            "candidate_key": candidate.key,
            "source_key": source.key,
            "reliability": reliability,
            "publication_policy": profile.publication_policy,
            "legal_ref": profile.legal_ref,
        },
    )
    await session.commit()
    return await _candidate_out(session, candidate)


@router.post("/candidates/{candidate_id}/reject", response_model=CandidateOut)
async def reject_candidate(
    candidate_id: uuid.UUID,
    body: CandidateReject,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> CandidateOut:
    candidate = await registry.get_candidate(session, candidate_id)
    registry.ensure_proposed(candidate)
    candidate.status = "rejected"
    candidate.decision_note = body.note
    candidate.decided_by = principal.user_id
    candidate.decided_at = utcnow()
    await audit.record(
        session,
        action="regional.candidate.reject",
        actor=principal,
        target_type="regional_candidate",
        target_id=str(candidate.id),
        details={"candidate_key": candidate.key, "note": body.note},
    )
    await session.commit()
    return await _candidate_out(session, candidate)


# --------------------------------------------------------------------------- dictionary


def _term_out(term: RegionalDictionaryTerm) -> TermOut:
    out = TermOut.model_validate(term)
    out.seeded = term.id in SEEDED_TERM_IDS
    return out


async def _get_term(session: AsyncSession, term_id: uuid.UUID) -> RegionalDictionaryTerm:
    term = await session.get(RegionalDictionaryTerm, term_id)
    if term is None:
        raise ApiError(404, "not_found", "Dictionary term not found")
    return term


async def _ensure_unique_term(
    session: AsyncSession, kind: str, normalized: str, country: str | None, exclude: uuid.UUID | None = None
) -> None:
    stmt = select(RegionalDictionaryTerm.id).where(
        RegionalDictionaryTerm.kind == kind,
        RegionalDictionaryTerm.normalized == normalized,
        RegionalDictionaryTerm.country.is_(None) if country is None else RegionalDictionaryTerm.country == country,
    )
    if exclude is not None:
        stmt = stmt.where(RegionalDictionaryTerm.id != exclude)
    if await session.scalar(stmt) is not None:
        raise ApiError(409, "conflict", "This term already exists for that kind and country")


def _normalized(kind: str, value: str) -> str:
    normalized = dictionary.normalize_term(kind, value)
    if not normalized or len(normalized) > 200:
        raise ApiError(422, "invalid_term", "The term has no matchable characters or is too long once normalized")
    return normalized


def _dictionary_keyset(stmt: Select[Any], cursor: str | None) -> Select[Any]:
    data = decode_cursor(cursor)
    if data is None:
        return stmt
    try:
        kind, normalized, ident = str(data["k"]), str(data["n"]), uuid.UUID(str(data["id"]))
    except (KeyError, ValueError):
        raise ApiError(422, "invalid_cursor", "Invalid pagination cursor") from None
    columns = (RegionalDictionaryTerm.kind, RegionalDictionaryTerm.normalized, RegionalDictionaryTerm.id)
    return stmt.where(tuple_(*columns) > tuple_(kind, normalized, ident))


@router.get("/dictionary", response_model=Page[TermOut])
async def list_terms(
    kind: TermKind | None = None,
    country: Country | None = None,
    q: Annotated[str | None, Query(min_length=1, max_length=100)] = None,
    enabled: bool | None = None,
    limit: Limit = 100,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:read")),
) -> Page[TermOut]:
    stmt = select(RegionalDictionaryTerm)
    if kind is not None:
        stmt = stmt.where(RegionalDictionaryTerm.kind == kind)
    if country is not None:
        stmt = stmt.where(RegionalDictionaryTerm.country == country)
    if enabled is not None:
        stmt = stmt.where(RegionalDictionaryTerm.enabled.is_(enabled))
    if q is not None:
        pattern = f"%{escape_like(q.strip())}%"
        folded = f"%{escape_like(dictionary.normalize(q))}%"
        stmt = stmt.where(
            or_(
                RegionalDictionaryTerm.value.ilike(pattern, escape="\\"),
                RegionalDictionaryTerm.normalized.ilike(folded, escape="\\"),
                func.array_to_string(RegionalDictionaryTerm.aliases, cast(" ", String)).ilike(pattern, escape="\\"),
            )
        )
    stmt = _dictionary_keyset(stmt, cursor).order_by(
        RegionalDictionaryTerm.kind, RegionalDictionaryTerm.normalized, RegionalDictionaryTerm.id
    )
    terms = list((await session.execute(stmt.limit(limit + 1))).scalars())
    next_cursor = None
    if len(terms) > limit:
        terms = terms[:limit]
        last = terms[-1]
        next_cursor = encode_cursor({"k": last.kind, "n": last.normalized, "id": str(last.id)})
    return Page[TermOut](items=[_term_out(t) for t in terms], next_cursor=next_cursor)


@router.post("/dictionary", status_code=201, response_model=TermOut)
async def create_term(
    body: TermCreate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:dictionary")),
) -> TermOut:
    normalized = _normalized(body.kind, body.value)
    await _ensure_unique_term(session, body.kind, normalized, body.country)
    term = RegionalDictionaryTerm(
        **body.model_dump(exclude={"script"}),
        normalized=normalized,
        script=body.script or dictionary.detect_script(body.value),
        created_by=principal.user_id,
    )
    session.add(term)
    await session.flush()
    await audit.record(
        session,
        action="regional.dictionary.create",
        actor=principal,
        target_type="regional_dictionary_term",
        target_id=str(term.id),
        details={"kind": term.kind, "value": term.value, "country": term.country, "weight": term.weight},
    )
    await session.commit()
    await session.refresh(term)
    return _term_out(term)


@router.patch("/dictionary/{term_id}", response_model=TermOut)
async def update_term(
    term_id: uuid.UUID,
    body: TermUpdate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:dictionary")),
) -> TermOut:
    term = await _get_term(session, term_id)
    changes = body.model_dump(exclude_unset=True)
    for field in ("value", "weight", "aliases", "enabled"):
        if field in changes and changes[field] is None:
            raise ApiError(422, "validation_error", f"{field} cannot be null")
    if term.kind in ("actor", "campaign") and "source_ref" in changes and not changes["source_ref"]:
        raise ApiError(422, "validation_error", "actor and campaign terms need a source_ref")
    if "value" in changes or "country" in changes:
        value = changes.get("value", term.value)
        normalized = _normalized(term.kind, value)
        await _ensure_unique_term(session, term.kind, normalized, changes.get("country", term.country), exclude=term.id)
        changes["normalized"] = normalized
    diff = {}
    for field, value in changes.items():
        if getattr(term, field) != value:
            diff[field] = {"from": getattr(term, field), "to": value}
            setattr(term, field, value)
    if diff:
        term.updated_at = utcnow()
        await audit.record(
            session,
            action="regional.dictionary.update",
            actor=principal,
            target_type="regional_dictionary_term",
            target_id=str(term.id),
            details={"kind": term.kind, "changes": diff},
        )
    await session.commit()
    await session.refresh(term)
    return _term_out(term)


@router.delete("/dictionary/{term_id}", status_code=204)
async def delete_term(
    term_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:dictionary")),
) -> Response:
    term = await _get_term(session, term_id)
    if term.id in SEEDED_TERM_IDS:
        raise ApiError(409, "seeded_term", "Seeded terms come back on the next seed run; disable this term instead")
    await audit.record(
        session,
        action="regional.dictionary.delete",
        actor=principal,
        target_type="regional_dictionary_term",
        target_id=str(term.id),
        details={"kind": term.kind, "value": term.value, "country": term.country},
    )
    await session.delete(term)
    await session.commit()
    return Response(status_code=204)


@router.post("/dictionary/test", response_model=DictionaryTestOut)
async def test_dictionary(
    body: DictionaryTestIn,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:read")),
) -> DictionaryTestOut:
    """Run the matcher on a sample text. Nothing is stored, audited or logged (the text may hold personal data)."""
    matcher = await dictionary.get_matcher(session)
    matches = matcher.match(body.text)
    scores = matcher.score(matches)
    threshold = int(((await registry.get_settings_row(session)).thresholds or {}).get("region_min_score", 40))
    return DictionaryTestOut(
        matches=[
            DictionaryMatchOut(
                kind=m.kind,
                term_id=m.term_id,
                value=m.value,
                country=m.country,
                weight=m.weight,
                span=m.span,
                matched=body.text[m.span[0] : m.span[1]],
            )
            for m in matches
        ],
        scores=scores,
        threshold=threshold,
        relevant=any(score >= threshold for score in scores.values()),
    )


# --------------------------------------------------------------------------- items


@router.get("/items", response_model=Page[ItemOut])
async def list_items(
    status: ItemStatus | None = None,
    source: Annotated[str | None, Query(max_length=48, pattern=SOURCE_KEY_PATTERN)] = None,
    country: Country | None = None,
    since: dt.datetime | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:read")),
) -> Page[ItemOut]:
    stmt = select(RegionalItem, FeedSource.key).join(FeedSource, FeedSource.id == RegionalItem.source_id)
    if status is not None:
        stmt = stmt.where(RegionalItem.status == status)
    if source is not None:
        stmt = stmt.where(FeedSource.key == source)
    if country is not None:
        stmt = stmt.where(RegionalItem.countries.contains([country]))
    if since is not None:
        stmt = stmt.where(RegionalItem.fetched_at >= since)
    keyset = created_keyset(decode_cursor(cursor), RegionalItem.fetched_at, RegionalItem.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = (
        await session.execute(stmt.order_by(RegionalItem.fetched_at.desc(), RegionalItem.id.desc()).limit(limit + 1))
    ).all()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        last = rows[-1][0]
        next_cursor = created_cursor(last.fetched_at, last.id)
    items = []
    for item, source_key in rows:
        fields = {name: getattr(item, name) for name in ItemOut.model_fields if name != "source_key"}
        items.append(ItemOut.model_validate(fields | {"source_key": source_key}))
    return Page[ItemOut](items=items, next_cursor=next_cursor)


# --------------------------------------------------------------------------- settings


def _settings_out(row: Any) -> SettingsOut:
    llm = dict(row.llm or {})
    return SettingsOut(
        publication_policy_by_reliability=dict(row.publication_policy_by_reliability or {}),
        thresholds=dict(row.thresholds or {}),
        digest=dict(row.digest or {}),
        global_critical_enabled=row.global_critical_enabled,
        llm=LlmSettingsOut(
            enabled=bool(llm.get("enabled", False)),
            telegram_content_allowed=bool(llm.get("telegram_content_allowed", False)),
            daily_budget_usd=float(llm.get("daily_budget_usd", 0)),
            telegram_legal_ref=llm.get("telegram_legal_ref"),
        ),
        updated_by=row.updated_by,
        updated_at=row.updated_at,
    )


@router.get("/settings", response_model=SettingsOut)
async def get_regional_settings(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:read")),
) -> SettingsOut:
    return _settings_out(await registry.get_settings_row(session))


@router.put("/settings", response_model=SettingsOut)
async def put_regional_settings(
    body: SettingsIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> SettingsOut:
    row = await registry.get_settings_row(session)
    old_llm = dict(row.llm or {})
    was_allowed = bool(old_llm.get("telegram_content_allowed"))
    allowed = body.llm.telegram_content_allowed
    if allowed and not was_allowed and not body.legal_ref:
        raise ApiError(
            422,
            "legal_ref_required",
            "Allowing Telegram content to reach an LLM needs the legal reference that approves it (legal_ref)",
        )
    llm: dict[str, Any] = body.llm.model_dump()
    if allowed:
        llm["telegram_legal_ref"] = body.legal_ref or old_llm.get("telegram_legal_ref")
    new = {
        "publication_policy_by_reliability": dict(body.publication_policy_by_reliability),
        "thresholds": body.thresholds.model_dump(),
        "digest": body.digest.model_dump(),
        "global_critical_enabled": body.global_critical_enabled,
        "llm": llm,
    }
    diff = {k: {"from": getattr(row, k), "to": v} for k, v in new.items() if getattr(row, k) != v}
    for field, value in new.items():
        setattr(row, field, value)
    row.updated_by = principal.user_id
    row.updated_at = utcnow()
    if diff:
        await audit.record(
            session,
            action="regional.settings.update",
            actor=principal,
            target_type="regional_settings",
            target_id="1",
            details={"changes": diff},
        )
    if allowed != was_allowed:
        await audit.record(
            session,
            action="regional.settings.telegram_content_allowed",
            actor=principal,
            target_type="regional_settings",
            target_id="1",
            details={"allowed": allowed, "legal_ref": llm.get("telegram_legal_ref") if allowed else None},
        )
    await session.commit()
    await session.refresh(row)
    return _settings_out(row)
