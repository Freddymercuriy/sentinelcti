"""Module 8 (Central Asia threat feed): sources, candidates, dictionary, items, incidents, LLM status, settings.

See docs/API.md, "Regional threat feed (Module 8)". Every state change is audited in the same transaction. Item
and incident responses carry masked fields only; ``POST /dictionary/test`` stores and logs nothing. The masked
claimed victim of an incident is shown only to principals with ``regional:review`` or when the incident's
``victim_disclosure`` is ``named``.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, Response
from sqlalchemy import Select, String, any_, cast, delete, exists, func, or_, select, tuple_, update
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
from app.core import audit, integrations
from app.core.redact import redact_text
from app.db import get_session
from app.feeds.base import connector_available
from app.feeds.schemas import FeedRunOut
from app.feeds.status import configured_integrations, feed_status, has_key
from app.models import (
    FeedRun,
    FeedSource,
    NotificationChannel,
    RegionalDictionaryTerm,
    RegionalIncident,
    RegionalItem,
    RegionalMedia,
    RegionalSourceCandidate,
    RegionalSourceProfile,
    Vulnerability,
    utcnow,
)
from app.models.alerting import SEVERITIES
from app.models.intel import SOURCE_KEY_PATTERN
from app.models.regional import COUNTRIES, ITEM_CATEGORIES, RegionalPublication
from app.regional import dictionary, registry
from app.regional.llm import budget
from app.regional.llm import service as llm_service
from app.regional.llm.gate import ONION_CONNECTORS, TELEGRAM_CONNECTORS
from app.regional.media import policy as media_policy
from app.regional.publish import policy as publish_policy
from app.regional.publish import render as publish_render
from app.regional.publish import sender as publisher
from app.regional.schemas import (
    CandidateApprove,
    CandidateOut,
    CandidateReject,
    CandidateStatus,
    Category,
    Country,
    CveLinkOut,
    DictionaryMatchOut,
    DictionaryTestIn,
    DictionaryTestOut,
    IncidentDetailOut,
    IncidentItemOut,
    IncidentOut,
    IncidentReview,
    IncidentSourceOut,
    ItemDetailOut,
    ItemOut,
    ItemStatus,
    LlmSettingsOut,
    LlmStatusOut,
    LlmUsageOut,
    MediaOut,
    MediaSettingsIn,
    MediaSettingsOut,
    OverviewOut,
    OverviewWindowOut,
    PipelineOut,
    PublicationKind,
    PublicationOut,
    PublicationStatus,
    PublishApprove,
    PublishDecisionOut,
    PublishingIn,
    PublishingOut,
    PublishReject,
    RegionalSourceOut,
    ReviewItemOut,
    ReviewStatus,
    SettingsIn,
    SettingsOut,
    Severity,
    SourceConnection,
    SourceCreate,
    SourceProfileOut,
    SourceUpdate,
    SummaryEdit,
    TelegramFloodWaitOut,
    TelegramStatusOut,
    TermCreate,
    TermKind,
    TermOut,
    TermUpdate,
)
from app.regional.seeds import SEEDED_TERM_IDS
from app.regional.telegram import client as telegram_client
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/regional", tags=["regional"])
# item fields that come from the joined feed source or from regional_media, not from the item row
_JOINED = frozenset({"source_key", "connector", "media_count", "media"})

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


# A run still marked "running" after this long died with its worker: it says nothing about the source.
STALE_RUN = dt.timedelta(minutes=30)


def source_connection(
    source: FeedSource, last_run: FeedRun | None, now: dt.datetime | None = None
) -> tuple[SourceConnection, str | None]:
    """``(connection, error)`` from the source's latest run (see ``SourceConnection``)."""
    now = now or utcnow()
    if last_run is not None and last_run.status == "running":
        if now - last_run.started_at < STALE_RUN:
            return "checking", None
        return ("offline", "the last run did not finish") if source.enabled else ("paused", None)
    if not source.enabled:
        return "paused", None
    if last_run is None:
        return "unknown", None
    if last_run.status == "failed":
        return "offline", last_run.error or "the last run failed"
    return "online", None


def _source_out(
    source: FeedSource, profile: RegionalSourceProfile | None, last_run: FeedRun | None, configured: set[str]
) -> RegionalSourceOut:
    key_present = has_key(source, configured)
    connection, connection_error = source_connection(source, last_run)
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
        connection=connection,
        connection_error=connection_error,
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
            **(
                {"invite_approval_ref": source.config["invite_approval_ref"]}
                if source.config.get("invite_approval_ref")
                else {}
            ),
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
    warnings: list[str] = []
    if enabled:
        registry.ensure_runnable(source.connector, dict(source.config or {}))
        await registry.ensure_logged_in(session, source.connector)
        warnings = await registry.onion_overlap_warnings(session, source)  # soft: enabling still proceeds
    if source.enabled != enabled:
        source.enabled = enabled
        await audit.record(
            session,
            action="regional.source.enable" if enabled else "regional.source.disable",
            actor=principal,
            target_type="feed_source",
            target_id=key,
            details={"connector": source.connector, **({"warnings": warnings} if warnings else {})},
        )
    await session.commit()
    out = await _describe_one(session, source)
    out.warnings = warnings
    return out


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


@router.delete("/sources/{key}", status_code=204)
async def delete_source(
    key: SourceKeyPath,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> Response:
    """Removes the source with its runs, profile and collected items (database cascades); the candidate it was
    approved from goes back to "proposed". The audit entry keeps what was removed."""
    source, profile = await registry.get_regional_source(session, key)
    items = await session.scalar(
        select(func.count()).select_from(RegionalItem).where(RegionalItem.source_id == source.id)
    )
    await audit.record(
        session,
        action="regional.source.delete",
        actor=principal,
        target_type="feed_source",
        target_id=key,
        details={
            "connector": source.connector,
            "config": dict(source.config or {}),
            "was_enabled": source.enabled,
            "items_deleted": int(items or 0),
            "legal_ref": profile.legal_ref if profile is not None else None,
        },
    )
    # an approved candidate must name its source: it goes back to "proposed", so it can be approved again
    await session.execute(
        update(RegionalSourceCandidate)
        .where(RegionalSourceCandidate.source_id == source.id)
        .values(status="proposed", source_id=None, decided_by=None, decided_at=None, decision_note=None)
    )
    await session.execute(delete(FeedSource).where(FeedSource.id == source.id))
    await session.commit()
    return Response(status_code=204)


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
    stmt = select(RegionalItem, FeedSource.key, FeedSource.connector).join(
        FeedSource, FeedSource.id == RegionalItem.source_id
    )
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
    counts = await _media_counts(session, [row[0].id for row in rows])
    items = []
    for item, source_key, connector in rows:
        fields = {name: getattr(item, name) for name in ItemOut.model_fields if name not in _JOINED}
        joined = {"source_key": source_key, "connector": connector, "media_count": counts.get(item.id, 0)}
        items.append(ItemOut.model_validate(fields | joined))
    return Page[ItemOut](items=items, next_cursor=next_cursor)


@router.get("/items/{item_id}", response_model=ItemDetailOut)
async def get_item(
    item_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:read")),
) -> ItemDetailOut:
    """One item with the derived fields of its analysed images (stage 5). Images themselves are never served."""
    row = (
        await session.execute(
            select(RegionalItem, FeedSource.key, FeedSource.connector)
            .join(FeedSource, FeedSource.id == RegionalItem.source_id)
            .where(RegionalItem.id == item_id)
        )
    ).first()
    if row is None:
        raise ApiError(404, "not_found", "Item not found")
    item, source_key, connector = row
    media = (await _media_rows(session, [item.id], principal)).get(item.id, [])
    fields = {name: getattr(item, name) for name in ItemDetailOut.model_fields if name not in _JOINED}
    joined = {"source_key": source_key, "connector": connector, "media_count": len(media), "media": media}
    return ItemDetailOut.model_validate(fields | joined)


# --------------------------------------------------------------------------- media (stage 5)


def _media_link() -> Any:
    """Join condition item <-> image: the item that first brought it, or any item listing its sha256."""
    return or_(RegionalMedia.item_id == RegionalItem.id, RegionalMedia.sha256 == any_(RegionalItem.media_sha256))


async def _media_counts(session: AsyncSession, item_ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
    if not item_ids:
        return {}
    rows = await session.execute(
        select(RegionalItem.id, func.count(func.distinct(RegionalMedia.sha256)))
        .join(RegionalMedia, _media_link())
        .where(RegionalItem.id.in_(item_ids))
        .group_by(RegionalItem.id)
    )
    return {item_id: int(count) for item_id, count in rows.all()}


def media_out(media: RegionalMedia, *, reviewer: bool) -> MediaOut:
    vision = dict(media.vision or {})
    return MediaOut(
        sha256=media.sha256,
        mime=media.mime,
        width=media.width,
        height=media.height,
        status=media.status,
        note=media.note,
        image_kind=media.image_kind,
        # the masked OCR text of an identity document or a list of people goes to reviewers only
        ocr_text=media.ocr_text if reviewer or not media.contains_personal_data else None,
        ocr_langs=media.ocr_langs,
        contains_personal_data=media.contains_personal_data,
        description_uz=vision.get("description_uz"),
        visible_domains=[str(v) for v in vision.get("visible_domains") or []],
        visible_orgs=[str(v) for v in vision.get("visible_orgs") or []],
        visible_actors=[str(v) for v in vision.get("visible_actors") or []],
        vision_model=vision.get("model"),
        quarantined=media.stored_path is not None,
        stored_until=media.stored_until if media.stored_path is not None else None,
        created_at=media.created_at,
    )


async def _media_rows(
    session: AsyncSession, item_ids: list[uuid.UUID], principal: Principal
) -> dict[uuid.UUID, list[MediaOut]]:
    if not item_ids:
        return {}
    reviewer = "regional:review" in principal.permissions
    rows = await session.execute(
        select(RegionalItem.id, RegionalMedia)
        .join(RegionalMedia, _media_link())
        .where(RegionalItem.id.in_(item_ids))
        .order_by(RegionalMedia.created_at, RegionalMedia.sha256)
    )
    out: dict[uuid.UUID, list[MediaOut]] = {}
    seen: set[tuple[uuid.UUID, str]] = set()
    for item_id, media in rows.all():
        if (item_id, media.sha256) not in seen:
            seen.add((item_id, media.sha256))
            out.setdefault(item_id, []).append(media_out(media, reviewer=reviewer))
    return out


# --------------------------------------------------------------------------- overview (stage 7)

OVERVIEW_WINDOWS = (7, 30)


def _zero_filled(keys: tuple[str, ...], counts: dict[Any, Any]) -> dict[str, int]:
    out = {key: int(counts.get(key, 0)) for key in keys}
    out.update({str(key): int(n) for key, n in counts.items() if key not in out})
    return out


async def _grouped(session: AsyncSession, column: Any, *where: Any) -> dict[Any, Any]:
    rows = await session.execute(select(column, func.count()).where(*where).group_by(column))
    return {key: n for key, n in rows.all()}


async def _overview_window(session: AsyncSession, now: dt.datetime, days: int) -> OverviewWindowOut:
    since = now - dt.timedelta(days=days)
    visible = (RegionalIncident.last_seen_at >= since, RegionalIncident.review_status != "irrelevant")
    total, without_country = (
        await session.execute(
            select(func.count(), func.count().filter(func.cardinality(RegionalIncident.countries) == 0)).where(*visible)
        )
    ).one()
    named = select(func.unnest(RegionalIncident.countries).label("country")).where(*visible).subquery()
    rows = await session.execute(select(named.c.country, func.count()).group_by(named.c.country))
    by_country: dict[Any, Any] = {country: n for country, n in rows.all()}
    return OverviewWindowOut(
        days=days,
        since=since,
        total=int(total),
        without_country=int(without_country),
        by_country=_zero_filled(COUNTRIES, by_country),
        by_category=_zero_filled(ITEM_CATEGORIES, await _grouped(session, RegionalIncident.category, *visible)),
        by_severity=_zero_filled(SEVERITIES, await _grouped(session, RegionalIncident.severity, *visible)),
    )


async def _pipeline(session: AsyncSession) -> PipelineOut:
    settings = _settings_out(await registry.get_settings_row(session))
    enabled = await _grouped(
        session,
        FeedSource.connector,
        FeedSource.module == "regional",
        FeedSource.enabled.is_(True),
        FeedSource.connector.in_([*TELEGRAM_CONNECTORS, *ONION_CONNECTORS]),
    )
    return PipelineOut(
        llm_enabled=settings.llm.enabled,
        media_enabled=settings.media.enabled,
        vision_enabled=settings.media.vision_enabled,
        publishing_enabled=settings.publishing.enabled,
        telegram_sources_enabled=sum(int(enabled.get(c, 0)) for c in TELEGRAM_CONNECTORS),
        onion_sources_enabled=sum(int(enabled.get(c, 0)) for c in ONION_CONNECTORS),
    )


@router.get("/overview", response_model=OverviewOut)
async def overview(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:read")),
) -> OverviewOut:
    """Counts per country, category and severity for the last 7 and 30 days (as the incident feed shows them),
    and the pipeline switches on/off. Read-only: no text, no source names; source health is ``GET /sources``."""
    now = utcnow()
    windows = [await _overview_window(session, now, days) for days in OVERVIEW_WINDOWS]
    return OverviewOut(generated_at=now, windows=windows, pipeline=await _pipeline(session))


# --------------------------------------------------------------------------- incidents


@router.get("/incidents", response_model=Page[IncidentOut])
async def list_incidents(
    country: Country | None = None,
    category: Category | None = None,
    severity: Severity | None = None,
    source: Annotated[str | None, Query(max_length=48, pattern=SOURCE_KEY_PATTERN)] = None,
    review_status: Annotated[
        ReviewStatus | None, Query(description="Default: every incident except those reviewed as irrelevant")
    ] = None,
    global_critical: bool | None = None,
    since: Annotated[dt.datetime | None, Query(description="last_seen_at >= since")] = None,
    until: Annotated[dt.datetime | None, Query(description="last_seen_at < until")] = None,
    q: Annotated[
        str | None, Query(min_length=1, max_length=200, description="Title contains (case-insensitive)")
    ] = None,
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:read")),
) -> Page[IncidentOut]:
    """Newest activity first (``last_seen_at``, then id)."""
    stmt = select(RegionalIncident)
    if review_status is None:
        stmt = stmt.where(RegionalIncident.review_status != "irrelevant")
    else:
        stmt = stmt.where(RegionalIncident.review_status == review_status)
    if country is not None:
        stmt = stmt.where(RegionalIncident.countries.contains([country]))
    if category is not None:
        stmt = stmt.where(RegionalIncident.category == category)
    if severity is not None:
        stmt = stmt.where(RegionalIncident.severity == severity)
    if global_critical is not None:
        stmt = stmt.where(RegionalIncident.global_critical.is_(global_critical))
    if since is not None:
        stmt = stmt.where(RegionalIncident.last_seen_at >= since)
    if until is not None:
        stmt = stmt.where(RegionalIncident.last_seen_at < until)
    if q is not None:
        stmt = stmt.where(RegionalIncident.title.ilike(f"%{escape_like(q)}%", escape="\\"))
    if source is not None:
        stmt = stmt.where(
            exists(
                select(RegionalItem.id)
                .join(FeedSource, FeedSource.id == RegionalItem.source_id)
                .where(RegionalItem.incident_id == RegionalIncident.id, FeedSource.key == source)
            )
        )
    keyset = created_keyset(decode_cursor(cursor), RegionalIncident.last_seen_at, RegionalIncident.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = list(
        (
            await session.execute(
                stmt.order_by(RegionalIncident.last_seen_at.desc(), RegionalIncident.id.desc()).limit(limit + 1)
            )
        ).scalars()
    )
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = created_cursor(rows[-1].last_seen_at, rows[-1].id)
    flags = await _incident_flags(session, [r.id for r in rows])
    return Page[IncidentOut](
        items=[IncidentOut.model_validate(r).model_copy(update=flags.get(r.id, {})) for r in rows],
        next_cursor=next_cursor,
    )


async def _incident_flags(session: AsyncSession, incident_ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, bool]]:
    """``{"telegram", "onion"}`` flags of ``incident_ids`` that have at least one report from such a connector."""
    if not incident_ids:
        return {}
    rows = await session.execute(
        select(RegionalItem.incident_id, FeedSource.connector)
        .join(FeedSource, FeedSource.id == RegionalItem.source_id)
        .where(
            RegionalItem.incident_id.in_(incident_ids),
            FeedSource.connector.in_([*TELEGRAM_CONNECTORS, *ONION_CONNECTORS]),
        )
        .distinct()
    )
    flags: dict[uuid.UUID, dict[str, bool]] = {}
    for incident_id, connector in rows.all():
        if incident_id is not None:
            flags.setdefault(incident_id, {})["onion" if connector in ONION_CONNECTORS else "telegram"] = True
    return flags


async def _incident_or_404(session: AsyncSession, incident_id: uuid.UUID, *, lock: bool = False) -> RegionalIncident:
    stmt = select(RegionalIncident).where(RegionalIncident.id == incident_id)
    incident = await session.scalar(stmt.with_for_update() if lock else stmt)
    if incident is None:
        raise ApiError(404, "not_found", "Incident not found")
    return incident


async def _incident_detail(
    session: AsyncSession, incident: RegionalIncident, principal: Principal
) -> IncidentDetailOut:
    rows = (
        await session.execute(
            select(RegionalItem, FeedSource, RegionalSourceProfile)
            .join(FeedSource, FeedSource.id == RegionalItem.source_id)
            .outerjoin(RegionalSourceProfile, RegionalSourceProfile.source_id == FeedSource.id)
            .where(RegionalItem.incident_id == incident.id)
            .order_by(RegionalItem.fetched_at, RegionalItem.id)
        )
    ).all()
    items: list[IncidentItemOut] = []
    sources: dict[uuid.UUID, IncidentSourceOut] = {}
    media = await _media_rows(session, [item.id for item, _, _ in rows], principal)
    for item, source, profile in rows:
        fields = {name: getattr(item, name) for name in IncidentItemOut.model_fields if name not in _JOINED}
        joined = {"source_key": source.key, "connector": source.connector, "media": media.get(item.id, [])}
        items.append(IncidentItemOut.model_validate(fields | joined))
        sources.setdefault(
            source.id,
            IncidentSourceOut(
                key=source.key,
                name=source.name,
                connector=source.connector,
                reliability=source.reliability,
                source_type=profile.source_type if profile else None,
                source_family=profile.source_family if profile else None,
                publication_policy=profile.publication_policy if profile else None,
            ),
        )
    known: dict[str, bool] = {}
    if incident.cves:
        found = await session.execute(
            select(Vulnerability.cve_id, Vulnerability.kev).where(Vulnerability.cve_id.in_(incident.cves))
        )
        known = {cve_id: bool(kev) for cve_id, kev in found.all()}
    show_victim = incident.victim_disclosure == "named" or "regional:review" in principal.permissions
    base = IncidentOut.model_validate(incident).model_dump() | {
        "telegram": any(item.connector in TELEGRAM_CONNECTORS for item in items),
        "onion": any(item.connector in ONION_CONNECTORS for item in items),
    }
    return IncidentDetailOut(
        **base,
        iocs=[{"type": str(i.get("type")), "value": str(i.get("value"))} for i in incident.iocs or []],
        mentions=list(incident.mentions or []),
        confidence_breakdown=list(incident.confidence_breakdown or []),
        cve_links=[CveLinkOut(cve_id=c, known=c in known, kev=known.get(c, False)) for c in incident.cves],
        claimed_victim=incident.claimed_victim if show_victim else None,
        review_note=incident.review_note,
        reviewed_by=incident.reviewed_by,
        reviewed_at=incident.reviewed_at,
        items=items,
        sources=sorted(sources.values(), key=lambda s: s.key),
    )


@router.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
async def get_incident(
    incident_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:read")),
) -> IncidentDetailOut:
    return await _incident_detail(session, await _incident_or_404(session, incident_id), principal)


@router.post("/incidents/{incident_id}/review", response_model=IncidentDetailOut)
async def review_incident(
    incident_id: uuid.UUID,
    body: IncidentReview,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:review")),
) -> IncidentDetailOut:
    """Mark an incident relevant or irrelevant. Nothing is deleted: ``irrelevant`` hides it from the default feed
    and marks its items ``rejected``; ``relevant`` confirms the items that were waiting for review."""
    incident = await _incident_or_404(session, incident_id, lock=True)
    previous = incident.review_status
    now = utcnow()
    incident.review_status = body.action
    incident.review_note = body.note
    incident.reviewed_by = principal.user_id
    incident.reviewed_at = now
    pending = ("needs_review", "relevant") if body.action == "irrelevant" else ("needs_review",)
    target = "rejected" if body.action == "irrelevant" else "relevant"
    changed = await session.execute(
        update(RegionalItem)
        .where(RegionalItem.incident_id == incident.id, RegionalItem.status.in_(pending))
        .values(status=target)
        .execution_options(synchronize_session=False)
    )
    await audit.record(
        session,
        action="regional.incident.review",
        actor=principal,
        target_type="regional_incident",
        target_id=str(incident.id),
        details={
            "from": previous,
            "to": body.action,
            "note": body.note,
            "items_updated": int(getattr(changed, "rowcount", 0) or 0),
        },
    )
    await session.commit()
    await session.refresh(incident)
    return await _incident_detail(session, incident, principal)


# --------------------------------------------------------------------------- publication (stage 3)


async def _publish_state(session: AsyncSession, incident: RegionalIncident) -> tuple[str, publisher.IncidentFacts]:
    row = await registry.get_settings_row(session)
    facts = (await publisher.incident_facts(session, [incident.id]))[incident.id]
    return publisher.decision_for(incident, facts, dict(row.publication_policy_by_reliability or {})), facts


def _preview(
    incident: RegionalIncident, facts: publisher.IncidentFacts, decision: str, *, update: bool, auto_llm_summary: bool
) -> str:
    """The post an approval would publish (``as_approved``: an approved incident may carry its LLM summary, so the
    analyst sees, and consents to, the exact text; they can replace it with ``edit-summary`` first)."""
    view = publisher.build_view(
        incident, facts, decision, auto_llm_summary=auto_llm_summary, update_post=update, as_approved=True
    )
    return publish_render.visible_text(publish_render.render_post(view))


@router.get("/review", response_model=Page[ReviewItemOut])
async def review_queue(
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:review")),
) -> Page[ReviewItemOut]:
    """Incidents whose publication needs an analyst's decision (policy ``review``), newest activity first. Only
    incidents seen in the publication window (72 h) are listed: older ones are no longer posted."""
    now = utcnow()
    stmt = select(RegionalIncident).where(
        RegionalIncident.publish_decision == "review",
        RegionalIncident.publish_review.is_(None),
        RegionalIncident.review_status != "irrelevant",
        RegionalIncident.last_seen_at >= now - publisher.WINDOW,
    )
    keyset = created_keyset(decode_cursor(cursor), RegionalIncident.last_seen_at, RegionalIncident.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = list(
        (
            await session.execute(
                stmt.order_by(RegionalIncident.last_seen_at.desc(), RegionalIncident.id.desc()).limit(limit + 1)
            )
        ).scalars()
    )
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = created_cursor(rows[-1].last_seen_at, rows[-1].id)
    ids = [r.id for r in rows]
    facts = await publisher.incident_facts(session, ids)
    flags = await _incident_flags(session, ids)
    auto_llm_summary = publisher.auto_llm_summary(await registry.get_settings_row(session))
    posted = set(
        (
            await session.execute(
                select(RegionalPublication.incident_id).where(
                    RegionalPublication.incident_id.in_(ids),
                    RegionalPublication.kind == "post",
                    RegionalPublication.status == "sent",
                )
            )
        ).scalars()
    )
    items = []
    for incident in rows:
        f = facts[incident.id]
        grades = [s.reliability for s in f.sources.values()] + (["A"] if incident.global_critical else [])
        base = IncidentOut.model_validate(incident).model_dump() | flags.get(incident.id, {})
        items.append(
            ReviewItemOut(
                **base,
                publish_decision=incident.publish_decision,
                publish_review=incident.publish_review,
                pending_kind="update" if incident.id in posted else "post",
                claimed_victim=incident.claimed_victim,
                victim_may_be_named=publish_policy.victim_may_be_named(
                    victim_disclosure="named", grades=grades, independent_families=incident.independent_source_count
                ),
                preview=_preview(
                    incident, f, "review", update=incident.id in posted, auto_llm_summary=auto_llm_summary
                ),
            )
        )
    return Page[ReviewItemOut](items=items, next_cursor=next_cursor)


async def _scheduled(session: AsyncSession, row: Any, incident: RegionalIncident, approved: bool) -> str:
    """What happens to an approved incident: ``post`` (next minute), ``digest`` (next daily digest), ``held``
    (publishing is off or no feed channel is enabled: it goes out once both are on, within the window) or ``none``
    (not approved, older than the 72 h publication window, or below the immediate threshold with the digest off)."""
    if not approved:
        return "none"
    if incident.last_seen_at.astimezone(dt.UTC) < utcnow() - publisher.WINDOW:
        return "none"
    immediate = publisher.SEVERITY_RANK.get(incident.severity, 0) >= publisher.immediate_floor(row)
    if not immediate and (row.digest or {}).get("enabled") is False:
        return "none"
    if publisher.enabled_since(row) is None or not await publisher.publishing_channels(session):
        return "held"
    return "post" if immediate else "digest"


async def _decision_out(session: AsyncSession, incident: RegionalIncident, decision: str) -> PublishDecisionOut:
    row = await registry.get_settings_row(session)
    return PublishDecisionOut(
        incident_id=incident.id,
        publish_decision=decision,
        publish_review=incident.publish_review,
        victim_disclosure=incident.victim_disclosure,
        summary_uz=incident.summary_uz,
        summary_source=incident.summary_source,
        publishing_enabled=publisher.enabled_since(row) is not None,
        scheduled=await _scheduled(
            session, row, incident, incident.publish_review == "approved" and decision != "never"
        ),
    )


@router.post("/incidents/{incident_id}/publish", response_model=PublishDecisionOut)
async def approve_publication(
    incident_id: uuid.UUID,
    body: PublishApprove,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:review")),
) -> PublishDecisionOut:
    """Approve publication (the review queue). ``never`` incidents (ransomware.live, onion) cannot be approved.
    Optionally set ``victim_disclosure``: ``named`` shows the organization only with a reliability A-B source or at
    least two independent source families; otherwise the post still says sector + country. Nothing is sent while
    publishing is off; high/critical incidents are posted, others go into the daily digest."""
    incident = await _incident_or_404(session, incident_id, lock=True)
    decision, _facts = await _publish_state(session, incident)
    if decision == "never":
        raise ApiError(409, "publication_never", "This incident can never be published (source policy 'never')")
    previous = {"publish_review": incident.publish_review, "victim_disclosure": incident.victim_disclosure}
    now = utcnow()
    incident.publish_review = "approved"
    incident.publish_review_note = body.note
    incident.publish_reviewed_by = principal.user_id
    incident.publish_reviewed_at = now
    incident.publish_decision = decision
    if body.victim_disclosure is not None:
        incident.victim_disclosure = body.victim_disclosure
    await audit.record(
        session,
        action="regional.incident.publish_approve",
        actor=principal,
        target_type="regional_incident",
        target_id=str(incident.id),
        details={
            "decision": decision,
            "from": previous,
            "victim_disclosure": incident.victim_disclosure,
            "note": body.note,
        },
    )
    await session.commit()
    await session.refresh(incident)
    return await _decision_out(session, incident, decision)


@router.post("/incidents/{incident_id}/reject", response_model=PublishDecisionOut)
async def reject_publication(
    incident_id: uuid.UUID,
    body: PublishReject,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:review")),
) -> PublishDecisionOut:
    """Do not publish this incident (it stays in the feed; only the publication is refused)."""
    incident = await _incident_or_404(session, incident_id, lock=True)
    decision, _facts = await _publish_state(session, incident)
    previous = incident.publish_review
    incident.publish_review = "rejected"
    incident.publish_review_note = body.note
    incident.publish_reviewed_by = principal.user_id
    incident.publish_reviewed_at = utcnow()
    incident.publish_decision = decision
    await audit.record(
        session,
        action="regional.incident.publish_reject",
        actor=principal,
        target_type="regional_incident",
        target_id=str(incident.id),
        details={"decision": decision, "from": previous, "note": body.note},
    )
    await session.commit()
    await session.refresh(incident)
    return await _decision_out(session, incident, decision)


@router.post("/incidents/{incident_id}/edit-summary", response_model=PublishDecisionOut)
async def edit_summary(
    incident_id: uuid.UUID,
    body: SummaryEdit,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:review")),
) -> PublishDecisionOut:
    """Replace the Uzbek summary with an analyst's text (``summary_source = analyst``; the pipeline keeps it).
    The text is masked like collected text before it is stored."""
    incident = await _incident_or_404(session, incident_id, lock=True)
    text_out = redact_text(body.summary_uz).text
    previous_source = incident.summary_source
    incident.summary_uz = text_out[:1200]
    incident.summary_source = "analyst"
    decision, _facts = await _publish_state(session, incident)
    await audit.record(
        session,
        action="regional.incident.edit_summary",
        actor=principal,
        target_type="regional_incident",
        target_id=str(incident.id),
        details={"from_source": previous_source, "length": len(incident.summary_uz)},
    )
    await session.commit()
    await session.refresh(incident)
    return await _decision_out(session, incident, decision)


@router.get("/publications", response_model=Page[PublicationOut])
async def list_publications(
    status: PublicationStatus | None = None,
    kind: PublicationKind | None = None,
    incident_id: uuid.UUID | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:read")),
) -> Page[PublicationOut]:
    """The publication log, newest first. ``last_error`` is sanitized (never the bot token)."""
    stmt = select(RegionalPublication, NotificationChannel.name).outerjoin(
        NotificationChannel, NotificationChannel.id == RegionalPublication.channel_id
    )
    if status is not None:
        stmt = stmt.where(RegionalPublication.status == status)
    if kind is not None:
        stmt = stmt.where(RegionalPublication.kind == kind)
    if incident_id is not None:
        stmt = stmt.where(RegionalPublication.incident_id == incident_id)
    keyset = created_keyset(decode_cursor(cursor), RegionalPublication.created_at, RegionalPublication.id)
    if keyset is not None:
        stmt = stmt.where(keyset)
    rows = (
        await session.execute(
            stmt.order_by(RegionalPublication.created_at.desc(), RegionalPublication.id.desc()).limit(limit + 1)
        )
    ).all()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        last = rows[-1][0]
        next_cursor = created_cursor(last.created_at, last.id)
    items = []
    for pub, channel_name in rows:
        ids = (pub.snapshot or {}).get("incident_ids") if pub.kind == "digest" else None
        out = PublicationOut.model_validate(pub).model_copy(
            update={
                "channel_name": channel_name,
                "incident_count": len(ids) if isinstance(ids, list) else int(pub.incident_id is not None),
            }
        )
        items.append(out)
    return Page[PublicationOut](items=items, next_cursor=next_cursor)


# --------------------------------------------------------------------------- local LLM


@router.get("/llm/status", response_model=LlmStatusOut)
async def llm_status(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:configure")),
) -> LlmStatusOut:
    """Provider, model, reachability (``/api/tags``, ``/api/version`` through the proxy) and today's usage."""
    row = await registry.get_settings_row(session)
    llm = dict(row.llm or {})
    provider_name = str(llm.get("provider") or "ollama")
    cap = int(llm.get("max_daily_calls") or llm_service.DEFAULT_MAX_DAILY_CALLS)
    usage = await budget.usage_today(session, provider_name, utcnow())
    provider = llm_service.build_provider(llm)
    reachable = model_present = False
    version: str | None = None
    error: str | None = "not_configured"
    if provider is not None:
        try:
            health = await provider.health()
        finally:
            closer = getattr(provider, "aclose", None)
            if closer is not None:
                await closer()
        reachable, model_present, version, error = (
            health.reachable,
            health.model_present,
            health.version,
            health.error,
        )
    return LlmStatusOut(
        enabled=bool(llm.get("enabled", False)),
        provider=provider_name,
        model=llm_service.model_name(llm),
        configured=provider is not None,
        reachable=reachable,
        model_present=model_present,
        version=version,
        error=error,
        today=LlmUsageOut(**usage),
        max_daily_calls=cap,
        cap_reached=usage["calls"] >= cap,
        telegram_content_allowed=bool(llm.get("telegram_content_allowed", False)),
    )


# --------------------------------------------------------------------------- Telegram reader


@router.get("/telegram/status", response_model=TelegramStatusOut)
async def telegram_status(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("regional:configure")),
) -> TelegramStatusOut:
    """Whether the MTProto reader can run. Never returns the phone number, the api_hash, the session or a code."""
    names = (telegram_client.API_INTEGRATION, telegram_client.SESSION_INTEGRATION)
    configured = await configured_integrations(session, names)
    session_integ = await integrations.get_integration(session, telegram_client.SESSION_INTEGRATION)
    session_present = telegram_client.SESSION_INTEGRATION in configured
    meta = dict(session_integ.config or {}) if session_integ is not None and session_present else {}
    logged_in_at = None
    if isinstance(meta.get("logged_in_at"), str):
        try:
            logged_in_at = dt.datetime.fromisoformat(meta["logged_in_at"])
        except ValueError:
            logged_in_at = None
    counts = dict(
        (
            await session.execute(
                select(FeedSource.connector, func.count())
                .where(
                    FeedSource.module == "regional",
                    FeedSource.enabled.is_(True),
                    FeedSource.connector.in_(TELEGRAM_CONNECTORS),
                )
                .group_by(FeedSource.connector)
            )
        ).all()
    )
    flood = await telegram_client.last_flood_wait()
    flood_out = None
    if flood is not None:
        try:
            flood_out = TelegramFloodWaitOut.model_validate(flood)
        except ValueError:
            flood_out = None
    first_name = meta.get("first_name")
    return TelegramStatusOut(
        api_credentials_present=telegram_client.API_INTEGRATION in configured,
        session_present=session_present,
        account_first_name=str(first_name)[:64] if isinstance(first_name, str) and first_name else None,
        logged_in_at=logged_in_at,
        last_flood_wait=flood_out,
        web_sources_enabled=int(counts.get("telegram_web", 0)),
        mtproto_sources_enabled=int(counts.get("telegram_mtproto", 0)),
    )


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
            provider=str(llm.get("provider") or "ollama"),
            model=llm.get("model"),
            max_daily_calls=int(llm.get("max_daily_calls") or 500),
        ),
        publishing=PublishingOut(
            enabled=publisher.enabled_since(row) is not None,
            enabled_at=_enabled_at(row),
            auto_llm_summary=publisher.auto_llm_summary(row),
        ),
        media=MediaSettingsOut(
            enabled=media_policy.media_enabled(row),
            vision_enabled=media_policy.media_settings(row).get("vision_enabled") is True,
        ),
        updated_by=row.updated_by,
        updated_at=row.updated_at,
    )


def _enabled_at(row: Any) -> dt.datetime | None:
    raw = publisher.publishing_settings(row).get("enabled_at")
    try:
        return dt.datetime.fromisoformat(raw) if isinstance(raw, str) else None
    except ValueError:
        return None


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


@router.put("/settings/publishing", response_model=SettingsOut)
async def put_publishing(
    body: PublishingIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> SettingsOut:
    """Turn publishing to the Telegram channel on or off (off by default). Switching it on records ``enabled_at``:
    only incidents seen from then on are posted, so the backlog never floods the channel. ``auto_llm_summary`` (off
    by default; omitted or null keeps it) lets posts no analyst approved carry the LLM summary instead of the
    template. Audited when either value changes."""
    row = await registry.get_settings_row(session)
    was = publisher.enabled_since(row) is not None
    was_llm = publisher.auto_llm_summary(row)
    llm = was_llm if body.auto_llm_summary is None else body.auto_llm_summary
    pairs = (("enabled", was, body.enabled), ("auto_llm_summary", was_llm, llm))
    changed = [name for name, old, new in pairs if old != new]
    if changed:
        now = utcnow()
        current = publisher.publishing_settings(row)
        row.publishing = {
            **current,
            "enabled": body.enabled,
            # enabled_at moves only when publishing is switched on, not when the summary opt-in changes
            "enabled_at": now.isoformat() if body.enabled and not was else current.get("enabled_at"),
            "auto_llm_summary": llm,
        }
        row.updated_by = principal.user_id
        row.updated_at = now
        channels = await publisher.publishing_channels(session)
        await audit.record(
            session,
            action="regional.settings.publishing",
            actor=principal,
            target_type="regional_settings",
            target_id="1",
            details={
                "enabled": body.enabled,
                "auto_llm_summary": llm,
                "changed": changed,
                "feed_channels": len(channels),
            },
        )
        await session.commit()
        await session.refresh(row)
    return _settings_out(row)


@router.put("/settings/media", response_model=SettingsOut)
async def put_media(
    body: MediaSettingsIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("regional:configure")),
) -> SettingsOut:
    """Turn image analysis on or off (off by default) and, separately, its vision LLM step (off by default; it only
    takes effect while image analysis and the LLM are on, and never for Telegram images unless the Telegram gate is
    open). Image analysis needs the media worker (``docker compose --profile media up -d``). Audited on change."""
    row = await registry.get_settings_row(session)
    current = media_policy.media_settings(row)
    new = {**current, "enabled": body.enabled, "vision_enabled": body.vision_enabled}
    changed = [key for key in ("enabled", "vision_enabled") if current.get(key) is not new[key]]
    if changed:
        row.media = new
        row.updated_by = principal.user_id
        row.updated_at = utcnow()
        await audit.record(
            session,
            action="regional.settings.media",
            actor=principal,
            target_type="regional_settings",
            target_id="1",
            details={"enabled": body.enabled, "vision_enabled": body.vision_enabled, "changed": changed},
        )
        await session.commit()
        await session.refresh(row)
    return _settings_out(row)
