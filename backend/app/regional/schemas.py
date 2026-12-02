"""Pydantic schemas for the ``/regional`` API (docs/API.md, "Regional threat feed (Module 8)")."""

from __future__ import annotations

import datetime as dt
import uuid
import zoneinfo
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from app.feeds.schemas import FeedRunOut
from app.feeds.status import FeedStatus
from app.models.intel import SOURCE_KEY_PATTERN
from app.models.regional import LEGAL_REF_PATTERN, MAX_LEGAL_REF, MAX_NOTE

Country = Literal["UZ", "KZ", "KG", "TJ", "TM"]
Reliability = Literal["A", "B", "C", "D", "E", "F"]
PublicationPolicy = Literal["auto", "auto_labeled", "review", "never"]
SourceType = Literal[
    "cert", "regulator", "vendor_research", "news", "regional_media", "aggregator", "telegram_channel", "onion_site"
]
Connector = Literal["rss", "html", "gdelt", "ransomwarelive", "telegram_web", "telegram_mtproto", "onion"]
CandidateStatus = Literal["proposed", "approved", "rejected"]
TermKind = Literal["country", "city", "tld", "org", "actor", "campaign", "keyword"]
Script = Literal["latn", "cyrl"]
ItemStatus = Literal["new", "relevant", "needs_review", "published", "rejected"]
Severity = Literal["info", "low", "medium", "high", "critical"]

SourceKey = Annotated[str, StringConstraints(min_length=1, max_length=48, pattern=SOURCE_KEY_PATTERN)]
LegalRef = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=2, max_length=MAX_LEGAL_REF, pattern=LEGAL_REF_PATTERN)
]
LiaRef = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100, pattern=LEGAL_REF_PATTERN)
]
Language = Annotated[
    str, StringConstraints(strip_whitespace=True, to_lower=True, pattern=r"^[a-z]{2,3}(-[a-z0-9]{2,8})?$")
]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_NOTE)]
Family = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
MIN_INTERVAL_SECONDS = 900  # regional sites are small: never poll more often than every 15 minutes
MAX_INTERVAL_SECONDS = 7 * 86400


def _distinct(values: list[Any] | None) -> list[Any] | None:
    if values is not None and len(set(values)) != len(values):
        raise ValueError("values must be distinct")
    return values


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------- sources


class SourceProfileOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    source_type: str
    country_focus: list[str]
    language: str | None
    publication_policy: str
    legal_ref: str
    approved_by: uuid.UUID
    approved_at: dt.datetime
    source_family: str
    attribution: str | None
    notes: str | None


class RegionalSourceOut(BaseModel):
    key: str
    name: str
    connector: str
    connector_available: bool
    enabled: bool
    status: FeedStatus
    requires_key: bool
    integration_name: str | None
    has_key: bool
    reliability: str
    interval_seconds: int
    config: dict[str, Any]
    lawful_basis: str
    purpose: str
    lia_ref: str | None
    last_run_at: dt.datetime | None
    last_success_at: dt.datetime | None
    consecutive_failures: int
    profile: SourceProfileOut | None
    last_run: FeedRunOut | None


class SourceCreate(_Body):
    key: SourceKey
    name: Name
    connector: Connector
    config: dict[str, Any] = Field(default_factory=dict)
    reliability: Reliability
    source_type: SourceType
    legal_ref: LegalRef
    country_focus: list[Country] = Field(max_length=5)
    language: Language | None = None
    publication_policy: PublicationPolicy | None = None
    interval_seconds: int = Field(default=3600, ge=MIN_INTERVAL_SECONDS, le=MAX_INTERVAL_SECONDS)
    lia_ref: LiaRef | None = None
    source_family: Family | None = None
    attribution: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] | None = None
    notes: Note | None = None

    _countries = field_validator("country_focus")(_distinct)


class SourceUpdate(_Body):
    """Partial update; omitted fields stay. ``key`` and ``connector`` never change; ``enabled`` has its own routes."""

    name: Name | None = None
    config: dict[str, Any] | None = None
    reliability: Reliability | None = None
    source_type: SourceType | None = None
    legal_ref: LegalRef | None = None
    country_focus: list[Country] | None = Field(default=None, max_length=5)
    language: Language | None = None
    publication_policy: PublicationPolicy | None = None
    interval_seconds: int | None = Field(default=None, ge=MIN_INTERVAL_SECONDS, le=MAX_INTERVAL_SECONDS)
    lia_ref: LiaRef | None = None
    source_family: Family | None = None
    attribution: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] | None = None
    notes: Note | None = None

    _countries = field_validator("country_focus")(_distinct)


# --------------------------------------------------------------------------- candidates


class CandidateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    key: str
    name: str
    url: str
    connector: str
    source_type: str
    country_focus: list[str]
    language: str | None
    suggested_reliability: str
    evidence_url: str | None
    rationale: str | None
    status: str
    decided_by: uuid.UUID | None
    decided_at: dt.datetime | None
    decision_note: str | None
    source_key: str | None = None


class CandidateApprove(_Body):
    legal_ref: LegalRef
    reliability: Reliability | None = None
    publication_policy: PublicationPolicy | None = None
    key: SourceKey | None = None
    name: Name | None = None
    config: dict[str, Any] | None = None
    interval_seconds: int | None = Field(default=None, ge=MIN_INTERVAL_SECONDS, le=MAX_INTERVAL_SECONDS)
    lia_ref: LiaRef | None = None


class CandidateReject(_Body):
    note: Note


# --------------------------------------------------------------------------- dictionary


class TermOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    kind: str
    value: str
    normalized: str
    country: str | None
    lang: str | None
    script: str | None
    weight: int
    sector: str | None
    aliases: list[str]
    enabled: bool
    source_ref: str | None
    created_by: uuid.UUID | None
    created_at: dt.datetime
    updated_at: dt.datetime
    seeded: bool = False


TermValue = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
SourceRef = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=500, pattern=r"^\S+$")]
Sector = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64, pattern=r"^[a-z_]+$")]


class TermCreate(_Body):
    kind: TermKind
    value: TermValue
    country: Country | None = None
    lang: Language | None = None
    script: Script | None = None
    weight: int = Field(default=50, ge=1, le=100)
    sector: Sector | None = None
    aliases: list[TermValue] = Field(default_factory=list, max_length=20)
    enabled: bool = True
    source_ref: SourceRef | None = None

    @model_validator(mode="after")
    def _sourced(self) -> TermCreate:
        if self.kind in ("actor", "campaign") and not self.source_ref:
            raise ValueError("actor and campaign terms need a source_ref (the published report that names them)")
        return self


class TermUpdate(_Body):
    """Partial update; ``kind`` never changes (delete and re-create instead)."""

    value: TermValue | None = None
    country: Country | None = None
    lang: Language | None = None
    script: Script | None = None
    weight: int | None = Field(default=None, ge=1, le=100)
    sector: Sector | None = None
    aliases: list[TermValue] | None = Field(default=None, max_length=20)
    enabled: bool | None = None
    source_ref: SourceRef | None = None


class DictionaryTestIn(_Body):
    text: str = Field(min_length=1, max_length=5000)


class DictionaryMatchOut(BaseModel):
    kind: str
    term_id: uuid.UUID
    value: str
    country: str | None
    weight: int
    span: tuple[int, int]
    matched: str


class DictionaryTestOut(BaseModel):
    matches: list[DictionaryMatchOut]
    scores: dict[str, int]
    threshold: int
    relevant: bool


# --------------------------------------------------------------------------- items


class ItemOut(BaseModel):
    """Masked fields only (the raw text was never stored)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_key: str
    title: str
    snippet: str
    canonical_url: str | None
    language: str | None
    published_at: dt.datetime | None
    fetched_at: dt.datetime
    last_seen_at: dt.datetime
    status: str
    countries: list[str]
    category: str | None
    severity: str | None
    contains_personal_data: bool
    redaction_counts: dict[str, int]


# --------------------------------------------------------------------------- settings


class Thresholds(_Body):
    immediate_min_severity: Severity
    region_min_score: int = Field(ge=1, le=100)


class Digest(_Body):
    time: str = Field(pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
    timezone: str = Field(min_length=1, max_length=64)
    enabled: bool

    @field_validator("timezone")
    @classmethod
    def _zone(cls, value: str) -> str:
        try:
            zoneinfo.ZoneInfo(value)
        except (zoneinfo.ZoneInfoNotFoundError, ValueError):
            raise ValueError("timezone must be an IANA time zone name") from None
        return value


class LlmSettings(_Body):
    enabled: bool
    telegram_content_allowed: bool
    daily_budget_usd: float = Field(ge=0, le=10_000)


class LlmSettingsOut(BaseModel):
    enabled: bool
    telegram_content_allowed: bool
    daily_budget_usd: float
    telegram_legal_ref: str | None = None


class SettingsOut(BaseModel):
    publication_policy_by_reliability: dict[str, str]
    thresholds: dict[str, Any]
    digest: dict[str, Any]
    global_critical_enabled: bool
    llm: LlmSettingsOut
    updated_by: uuid.UUID | None
    updated_at: dt.datetime


class SettingsIn(_Body):
    """Full replacement of the settings row. Allowing Telegram content into an LLM needs ``legal_ref``."""

    publication_policy_by_reliability: dict[Reliability, PublicationPolicy]
    thresholds: Thresholds
    digest: Digest
    global_critical_enabled: bool
    llm: LlmSettings
    legal_ref: LegalRef | None = None

    @field_validator("publication_policy_by_reliability")
    @classmethod
    def _every_grade(cls, value: dict[str, str]) -> dict[str, str]:
        if set(value) != {"A", "B", "C", "D", "E", "F"}:
            raise ValueError("publication_policy_by_reliability needs a policy for every grade A-F")
        return dict(sorted(value.items()))
