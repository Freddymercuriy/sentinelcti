"""The ``indicator`` sink (see ``app.feeds.base``): persists IOC observations inside the runner's transaction.

Per chunk of at most ``CHUNK_SIZE`` observations:

1. canonicalize (invalid -> ``rejected``); drop allowlisted values (non-expired entries -> ``allowlisted``);
2. prefetch once: existing IOCs (``FOR UPDATE``), all their sightings with source reliability, verified
   matchable assets, live allowlist entries and the ATT&CK ids in the catalogue (no per-IOC queries);
3. merge per IOC: sighting (times_seen, first/last seen, source confidence, source ref, minimized context),
   confidence from every sighting (noisy-OR x decay), TTL/expiry, tags, threat types, families, ATT&CK ids,
   most restrictive TLP, status, STIX document, ``attributes`` (sibling hashes, file type, matched assets);
4. upsert ``iocs`` (``INSERT ... ON CONFLICT (type, value_sha256)``) and ``ioc_sightings``
   (``ON CONFLICT (ioc_id, source_id)``) in bulk, then write outbox events in the same transaction:
   ``ioc.created`` (new IOCs), ``ioc.updated`` (changed existing IOCs) and ``ioc.asset_match`` once per
   (IOC, verified asset), tracked in ``attributes["matched_asset_ids"]``.

Concurrency: a transaction-scoped advisory lock serializes indicator-sink batches (different sources may run in
parallel workers) and the ``FOR UPDATE`` prefetch serializes against API edits, so merges never lose data.
The sink writes through Core statements: ORM ``Ioc`` instances already loaded in the same session are not
refreshed (load with ``populate_existing`` when reusing a session).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, cast

from sqlalchemy import Table, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.attack_map import is_technique_id, suggest_for_threat_types
from app.core.events import emit
from app.feeds.base import IndicatorObservation, SinkContext, SinkCounts, register_sink
from app.intel import scoring, stix
from app.intel.canonical import HASH_LENGTHS, InvalidIndicator, canonical_hash, canonicalize, normalize_tag
from app.intel.matching import AllowlistMatcher, AssetMatcher
from app.models import AllowlistEntry, Asset, AttackTechnique, FeedSource, Ioc, IocSighting
from app.models.intel import ioc_id, value_hash

CHUNK_SIZE = 2000
MAX_TAGS = 50
MAX_LIST_ITEMS = 50
MAX_CONTEXT_KEYS = 20
MAX_CONTEXT_BYTES = 2048
TLP_ORDER = ("clear", "green", "amber", "amber+strict", "red")
TLP_ALIASES = {"white": "clear", "amber_strict": "amber+strict", "amber-strict": "amber+strict"}
MATCHABLE_ASSET_TYPES = ("ipv4", "ipv6", "cidr", "domain", "hostname")
HASH_TYPES = frozenset(HASH_LENGTHS.values())
SINK_LOCK_KEY = int.from_bytes(hashlib.sha256(b"sentinel:indicator-sink").digest()[:8], "big", signed=True)
IOC_TABLE = cast(Table, Ioc.__table__)
SIGHTING_TABLE = cast(Table, IocSighting.__table__)

_THREAT_TYPE_CHARS = re.compile(r"[^a-z0-9]+")
_PERSONAL_KEY = re.compile(
    r"reporter|author|submitter|user|e-?mail|comment|description|name|phone|handle|contact", re.I
)
_UNKNOWN_FAMILIES = frozenset({"unknown", "unknown malware", "none", "n/a", "na", "null"})


# --------------------------------------------------------------------------- normalizers


def normalize_tlp(value: str | None, default: str) -> str:
    v = (value or "").strip().lower().removeprefix("tlp:")
    v = TLP_ALIASES.get(v, v)
    return v if v in TLP_ORDER else default


def most_restrictive_tlp(values: Iterable[str]) -> str:
    return max(values, key=TLP_ORDER.index, default="clear")


def normalize_threat_type(value: str) -> str | None:
    v = _THREAT_TYPE_CHARS.sub("_", value.strip().lower()).strip("_")[:64]
    return v or None


def normalize_family(value: str) -> str | None:
    v = " ".join(value.split())[:100]
    return None if not v or v.lower() in _UNKNOWN_FAMILIES else v


def normalize_technique(value: str) -> str | None:
    v = value.strip().upper()
    return v if is_technique_id(v) else None


def merge_unique(
    existing: Sequence[str], new: Iterable[str | None], *, limit: int = MAX_LIST_ITEMS, casefold: bool = False
) -> list[str]:
    out = list(existing)
    seen = {x.casefold() if casefold else x for x in out}
    for item in new:
        if not item or len(out) >= limit:
            continue
        key = item.casefold() if casefold else item
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _scalar_ok(value: Any) -> bool:
    if isinstance(value, float):
        return math.isfinite(value)
    return value is None or isinstance(value, (bool, int, str))


def sanitize_context(context: dict[str, Any] | None) -> dict[str, Any]:
    """Small, non-personal source context: scalars and short scalar lists; no reporter/author/e-mail/free text."""
    out: dict[str, Any] = {}
    for key, value in (context or {}).items():
        if len(out) >= MAX_CONTEXT_KEYS:
            break
        if not isinstance(key, str) or not key or len(key) > 40 or _PERSONAL_KEY.search(key):
            continue
        if isinstance(value, str):
            if "@" not in value:
                out[key] = value[:256]
        elif _scalar_ok(value):
            out[key] = value
        elif isinstance(value, (list, tuple)) and all(_scalar_ok(v) for v in value):
            out[key] = [v[:64] if isinstance(v, str) else v for v in value if not (isinstance(v, str) and "@" in v)][
                :10
            ]
    while out and len(json.dumps(out, default=str)) > MAX_CONTEXT_BYTES:
        out.pop(next(reversed(out)))
    return out


def _utc(value: dt.datetime) -> dt.datetime:
    return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value.astimezone(dt.UTC)


def _window(observation: IndicatorObservation, now: dt.datetime) -> tuple[dt.datetime, dt.datetime]:
    last = _utc(observation.last_seen or observation.first_seen or now)
    first = _utc(observation.first_seen or last)
    last = min(last, now)
    return min(first, last), last


# --------------------------------------------------------------------------- state


@dataclass
class SightingState:
    source_id: uuid.UUID
    source_key: str
    reliability: str
    source_ref: str | None
    first_seen: dt.datetime
    last_seen: dt.datetime
    times_seen: int
    source_confidence: int
    context: dict[str, Any] = field(default_factory=dict)


@dataclass
class IocState:
    """Mutable view of an ``iocs`` row (also satisfies ``app.intel.stix.IndicatorLike``)."""

    id: uuid.UUID
    type: str
    value: str
    status: str
    confidence: int
    base_confidence: int
    first_seen: dt.datetime
    last_seen: dt.datetime
    expires_at: dt.datetime
    ttl_seconds: int
    tlp: str
    threat_types: list[str]
    malware_families: list[str]
    attack_techniques: list[str]
    tags: list[str]
    source_count: int
    attributes: dict[str, Any]
    stix: dict[str, Any] = field(default_factory=dict)
    created_at: dt.datetime | None = None
    updated_at: dt.datetime | None = None

    @classmethod
    def from_row(cls, row: Any) -> IocState:
        return cls(**{name: row[name] for name in cls.__dataclass_fields__})

    def comparable(self) -> tuple[Any, ...]:
        return (
            self.status,
            self.confidence,
            self.base_confidence,
            self.first_seen,
            self.last_seen,
            self.expires_at,
            self.ttl_seconds,
            self.tlp,
            tuple(self.threat_types),
            tuple(self.malware_families),
            tuple(self.attack_techniques),
            tuple(self.tags),
            self.source_count,
            json.dumps(self.attributes, sort_keys=True, default=str),
        )

    def row(self) -> dict[str, Any]:
        values = {name: getattr(self, name) for name in self.__dataclass_fields__}
        values["value_sha256"] = value_hash(self.value)
        return values


def event_payload(state: IocState, sources: Sequence[str]) -> dict[str, Any]:
    """``ioc.created`` payload (docs/API.md "Domain events")."""
    return {
        "ioc_id": str(state.id),
        "type": state.type,
        "value": state.value,
        "confidence": state.confidence,
        "sources": list(sources),
        "tags": list(state.tags),
        "threat_types": list(state.threat_types),
        "malware_families": list(state.malware_families),
        "tlp": state.tlp,
        "attack_techniques": list(state.attack_techniques),
    }


def evidence_for(sightings: Iterable[SightingState]) -> list[scoring.Evidence]:
    return [scoring.Evidence(scoring.reliability(s.reliability), s.source_confidence) for s in sightings]


# --------------------------------------------------------------------------- prefetch


async def load_allowlist(session: AsyncSession, now: dt.datetime) -> AllowlistMatcher:
    rows = await session.execute(
        select(AllowlistEntry.id, AllowlistEntry.type, AllowlistEntry.value).where(
            or_(AllowlistEntry.expires_at.is_(None), AllowlistEntry.expires_at > now)
        )
    )
    return AllowlistMatcher((r.id, r.type, r.value) for r in rows)


async def load_asset_matcher(session: AsyncSession) -> AssetMatcher:
    rows = await session.execute(
        select(Asset.id, Asset.type, Asset.value).where(
            Asset.verified_at.is_not(None), Asset.type.in_(MATCHABLE_ASSET_TYPES)
        )
    )
    return AssetMatcher((r.id, r.type, r.value) for r in rows)


async def load_sightings(session: AsyncSession, ioc_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, list[SightingState]]:
    out: dict[uuid.UUID, list[SightingState]] = {}
    if not ioc_ids:
        return out
    s = SIGHTING_TABLE.c
    rows = await session.execute(
        select(
            s.ioc_id,
            s.source_id,
            s.source_ref,
            s.first_seen,
            s.last_seen,
            s.times_seen,
            s.source_confidence,
            s.context,
            FeedSource.key,
            FeedSource.reliability,
        )
        .join(FeedSource, FeedSource.id == s.source_id)
        .where(s.ioc_id.in_(ioc_ids))
    )
    for r in rows:
        out.setdefault(r.ioc_id, []).append(
            SightingState(
                source_id=r.source_id,
                source_key=r.key,
                reliability=r.reliability,
                source_ref=r.source_ref,
                first_seen=r.first_seen,
                last_seen=r.last_seen,
                times_seen=r.times_seen,
                source_confidence=r.source_confidence,
                context=dict(r.context or {}),
            )
        )
    return out


async def _load_iocs(session: AsyncSession, ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, IocState]:
    t = IOC_TABLE
    rows = (await session.execute(select(t).where(t.c.id.in_(ids)).with_for_update())).mappings()
    return {row["id"]: IocState.from_row(row) for row in rows}


async def technique_validator(session: AsyncSession, candidates: set[str]) -> Callable[[str], bool]:
    """Ids present in ``attack_techniques``; when the catalogue is empty, any format-valid id."""
    if not candidates:
        return lambda _t: False
    known = set((await session.execute(select(AttackTechnique.id).where(AttackTechnique.id.in_(candidates)))).scalars())
    if known:
        return known.__contains__
    if await session.scalar(select(AttackTechnique.id).limit(1)) is None:
        return is_technique_id
    return lambda _t: False


# --------------------------------------------------------------------------- merge


def _lift_attributes(ioc_type: str, value: str, contexts: Iterable[dict[str, Any]]) -> dict[str, Any]:
    lifted: dict[str, Any] = {}
    if ioc_type not in HASH_TYPES:
        return lifted
    siblings: dict[str, str] = {}
    for context in contexts:
        for hash_type in sorted(HASH_TYPES - {ioc_type}):
            candidate = context.get(hash_type)
            if isinstance(candidate, str):
                try:
                    siblings[hash_type] = canonical_hash(candidate, hash_type)
                except InvalidIndicator:
                    continue
        file_type = context.get("file_type")
        if isinstance(file_type, str) and 0 < len(file_type) <= 32:
            lifted["file_type"] = file_type
    if siblings:
        lifted["sibling_hashes"] = siblings
    return lifted


def _merge_attributes(existing: dict[str, Any], lifted: dict[str, Any]) -> dict[str, Any]:
    merged = dict(existing)
    for key, value in lifted.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = {**merged[key], **value}
        else:
            merged[key] = value
    return merged


@dataclass
class _Outcome:
    state: IocState
    sighting: SightingState
    sources: list[str]
    is_new: bool
    changed: bool
    new_asset_ids: list[str]


def merge_observations(
    *,
    key: tuple[str, str],
    observations: Sequence[IndicatorObservation],
    old: IocState | None,
    other_sightings: Sequence[SightingState],
    previous: SightingState | None,
    source: FeedSource,
    now: dt.datetime,
    valid_technique: Callable[[str], bool],
    assets: AssetMatcher,
) -> _Outcome:
    ioc_type, value = key
    windows = [_window(o, now) for o in observations]
    first = min(w[0] for w in windows)
    last = max(w[1] for w in windows)
    latest = observations[0]
    latest_last = windows[0][1]
    for o, (_f, last_seen) in zip(observations, windows, strict=True):
        if last_seen >= latest_last:
            latest, latest_last = o, last_seen

    contexts = [sanitize_context(o.context) for o in observations]
    context = dict(previous.context) if previous else {}
    for c in contexts:
        context.update(c)
    refs = [o.source_ref for o in observations if o.source_ref]
    sighting = SightingState(
        source_id=source.id,
        source_key=source.key,
        reliability=source.reliability,
        source_ref=(refs[-1] if refs else (previous.source_ref if previous else None)),
        first_seen=min(previous.first_seen, first) if previous else first,
        last_seen=max(previous.last_seen, last) if previous else last,
        times_seen=(previous.times_seen if previous else 0) + len(observations),
        source_confidence=scoring.clamp(
            latest.confidence if latest.confidence is not None else source.default_confidence
        ),
        context=sanitize_context(context),
    )
    if sighting.source_ref:
        sighting.source_ref = sighting.source_ref[:200]
    sightings = [*other_sightings, sighting]

    first_seen = min(old.first_seen, first) if old else first
    last_seen = max(old.last_seen, last) if old else last
    if old is None or last >= old.last_seen:
        ttl = scoring.ttl_seconds(ioc_type, latest.ttl_seconds)
    else:
        ttl = old.ttl_seconds
    expires_at = last_seen + dt.timedelta(seconds=ttl)
    score = scoring.confidence_for(evidence_for(sightings), ioc_type=ioc_type, last_seen=last_seen, now=now)

    tags = merge_unique(
        old.tags if old else [], (normalize_tag(t) for o in observations for t in o.tags), limit=MAX_TAGS
    )
    threat_types = merge_unique(
        old.threat_types if old else [], (normalize_threat_type(t) for o in observations for t in o.threat_types)
    )
    families = merge_unique(
        old.malware_families if old else [],
        (normalize_family(f) for o in observations for f in o.malware_families),
        casefold=True,
    )
    candidates = [normalize_technique(t) for o in observations for t in o.attack_techniques]
    candidates += suggest_for_threat_types(threat_types)
    techniques = merge_unique(old.attack_techniques if old else [], (t for t in candidates if t and valid_technique(t)))
    tlp = most_restrictive_tlp(
        [*([old.tlp] if old else []), *(normalize_tlp(o.tlp, source.default_tlp) for o in observations)]
    )
    if old is None or old.status in ("active", "expired"):
        status = "active" if expires_at > now else "expired"
    else:
        status = old.status  # false_positive / allowlisted are analyst decisions

    attributes = _merge_attributes(old.attributes if old else {}, _lift_attributes(ioc_type, value, contexts))
    new_asset_ids: list[str] = []
    if status == "active":
        matched = list(attributes.get("matched_asset_ids", []))
        new_asset_ids = [str(a) for a in assets.match(ioc_type, value) if str(a) not in matched]
        if new_asset_ids:
            attributes["matched_asset_ids"] = matched + new_asset_ids

    state = IocState(
        id=ioc_id(ioc_type, value),
        type=ioc_type,
        value=value,
        status=status,
        confidence=score.confidence,
        base_confidence=score.base,
        first_seen=first_seen,
        last_seen=last_seen,
        expires_at=expires_at,
        ttl_seconds=ttl,
        tlp=tlp,
        threat_types=threat_types,
        malware_families=families,
        attack_techniques=techniques,
        tags=tags,
        source_count=len({s.source_id for s in sightings}),
        attributes=attributes,
        stix=old.stix if old else {},
        created_at=old.created_at if old else now,
        updated_at=old.updated_at if old else now,
    )
    changed = old is None or old.comparable() != state.comparable()
    if changed:
        state = replace(state, updated_at=now)
        state.stix = stix.document_for(state)
    sources = sorted({s.source_key for s in sightings})
    return _Outcome(state, sighting, sources, old is None, changed, new_asset_ids)


# --------------------------------------------------------------------------- writes


def _ioc_upsert() -> Any:
    t = IOC_TABLE
    stmt = pg_insert(t)
    keep = {"id", "type", "value", "value_sha256", "created_at"}
    return stmt.on_conflict_do_update(
        index_elements=[t.c.type, t.c.value_sha256],
        set_={c.name: stmt.excluded[c.name] for c in t.c if c.name not in keep},
    )


def _sighting_upsert() -> Any:
    t = SIGHTING_TABLE
    stmt = pg_insert(t)
    return stmt.on_conflict_do_update(
        index_elements=[t.c.ioc_id, t.c.source_id],
        set_={c.name: stmt.excluded[c.name] for c in t.c if c.name not in ("ioc_id", "source_id")},
    )


def _sighting_row(ioc: uuid.UUID, s: SightingState) -> dict[str, Any]:
    return {
        "ioc_id": ioc,
        "source_id": s.source_id,
        "source_ref": s.source_ref,
        "first_seen": s.first_seen,
        "last_seen": s.last_seen,
        "times_seen": s.times_seen,
        "source_confidence": s.source_confidence,
        "context": s.context,
    }


# --------------------------------------------------------------------------- sink


@register_sink("indicator")
async def indicator_sink(ctx: SinkContext, items: Sequence[IndicatorObservation]) -> SinkCounts:
    counts = SinkCounts()
    for start in range(0, len(items), CHUNK_SIZE):
        counts += await _process_chunk(ctx, items[start : start + CHUNK_SIZE])
    return counts


async def _process_chunk(ctx: SinkContext, items: Sequence[IndicatorObservation]) -> SinkCounts:
    session, source, now = ctx.session, ctx.source, _utc(ctx.now)
    counts = SinkCounts()
    await session.execute(select(func.pg_advisory_xact_lock(SINK_LOCK_KEY)))

    allowlist = await load_allowlist(session, now)
    grouped: dict[tuple[str, str], list[IndicatorObservation]] = {}
    for item in items:
        try:
            canon = canonicalize(item.type, item.value)
        except InvalidIndicator:
            counts.rejected += 1
            continue
        if allowlist.match(canon.type, canon.value):
            counts.allowlisted += 1
            continue
        grouped.setdefault((canon.type, canon.value), []).append(item)
    if not grouped:
        return counts

    ids = {key: ioc_id(*key) for key in grouped}
    existing = await _load_iocs(session, list(ids.values()))
    sightings = await load_sightings(session, list(existing))
    assets = await load_asset_matcher(session)
    candidate_techniques = {
        t for obs in items for raw in obs.attack_techniques if (t := normalize_technique(raw)) is not None
    }
    threat_types = {t for obs in items for t in obs.threat_types} | {
        t for state in existing.values() for t in state.threat_types
    }
    candidate_techniques.update(suggest_for_threat_types(normalize_threat_type(t) or "" for t in threat_types))
    valid_technique = await technique_validator(session, candidate_techniques)

    ioc_rows: list[dict[str, Any]] = []
    sighting_rows: list[dict[str, Any]] = []
    events: list[tuple[str, uuid.UUID, dict[str, Any]]] = []
    for key, observations in grouped.items():
        iid = ids[key]
        all_sightings = sightings.get(iid, [])
        outcome = merge_observations(
            key=key,
            observations=observations,
            old=existing.get(iid),
            other_sightings=[s for s in all_sightings if s.source_id != source.id],
            previous=next((s for s in all_sightings if s.source_id == source.id), None),
            source=source,
            now=now,
            valid_technique=valid_technique,
            assets=assets,
        )
        sighting_rows.append(_sighting_row(iid, outcome.sighting))
        if outcome.changed:
            ioc_rows.append(outcome.state.row())
        payload = event_payload(outcome.state, outcome.sources)
        if outcome.is_new:
            counts.created += 1
            events.append(("ioc.created", iid, payload))
        else:
            counts.updated += 1
            if outcome.changed:
                events.append(("ioc.updated", iid, {"ioc_id": str(iid)}))
        events.extend(("ioc.asset_match", iid, {**payload, "asset_id": a}) for a in outcome.new_asset_ids)

    if ioc_rows:
        await session.execute(_ioc_upsert(), ioc_rows)
    await session.execute(_sighting_upsert(), sighting_rows)
    for event_type, iid, payload in events:
        await emit(session, event_type, entity_type="ioc", entity_id=iid, payload=payload)
    await session.flush()
    return counts
