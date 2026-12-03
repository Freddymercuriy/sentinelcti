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
Category = Literal[
    "ransomware",
    "data_leak",
    "phishing_fraud",
    "ddos_hacktivism",
    "defacement",
    "apt_espionage",
    "malware_campaign",
    "vulnerability",
    "access_sale",
    "other",
]
ReviewStatus = Literal["unreviewed", "relevant", "irrelevant"]
LlmProvider = Literal["ollama"]  # extensible: other providers (e.g. a paid fallback) are not decided yet
ModelName = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$"),
]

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


# Whether the platform could reach the source on its latest run: online (it answered), offline (the run failed),
# checking (a run is in progress), unknown (never run) or paused (the source is disabled).
SourceConnection = Literal["online", "offline", "checking", "unknown", "paused"]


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
    connection: SourceConnection = "unknown"
    connection_error: str | None = None
    # soft warnings of an enable request (an onion source whose group an enabled ransomware.live source already
    # reports); empty everywhere else
    warnings: list[str] = Field(default_factory=list)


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


# --------------------------------------------------------------------------- media (stage 5)


class MediaOut(BaseModel):
    """What was derived from one image attached to a report. The image itself is never served: no URL, no path and
    no bytes. ``ocr_text`` is masked; for an image that showed personal data it is returned to reviewers only."""

    sha256: str
    mime: str
    width: int | None
    height: int | None
    status: str  # queued, processing, done, rejected, failed
    note: str | None  # reason code (decode_decompression_bomb, ocr_timeout, mrz, telegram_gate ...)
    image_kind: str | None
    ocr_text: str | None
    ocr_langs: str | None
    contains_personal_data: bool
    description_uz: str | None = None  # validated vision summary
    visible_domains: list[str] = []
    visible_orgs: list[str] = []
    visible_actors: list[str] = []
    vision_model: str | None = None
    quarantined: bool  # a sanitized copy is still in the media worker's quarantine (deleted at stored_until)
    stored_until: dt.datetime | None
    created_at: dt.datetime


class MediaSettingsOut(BaseModel):
    enabled: bool = False
    vision_enabled: bool = False


class MediaSettingsIn(_Body):
    """``PUT /regional/settings/media``: image analysis (off by default) and its vision LLM step (a second switch, off
    by default; it only takes effect while ``enabled`` and the LLM are on). Audited."""

    enabled: bool
    vision_enabled: bool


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
    incident_id: uuid.UUID | None
    is_claim: bool | None
    classifier: str | None  # "rules" or "llm:<model>"
    classify_note: str | None  # reason code when the LLM was not used (e.g. llm_disabled, llm_timeout)
    connector: str  # the source's connector; telegram_web/telegram_mtproto items link to https://t.me/<channel>/<id>
    has_media: bool
    media_count: int = 0  # analysed images (stage 5; GET /regional/items/{id} lists them)


class ItemDetailOut(ItemOut):
    media: list[MediaOut] = []


# --------------------------------------------------------------------------- incidents


class IncidentOut(BaseModel):
    """An incident in the feed: masked title, structured facts, confidence (0..1) and review state."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    category: str
    severity: str
    countries: list[str]
    sectors: list[str]
    actors: list[str]
    cves: list[str]
    is_claim: bool
    global_critical: bool
    confidence: float
    source_count: int
    independent_source_count: int
    review_status: str
    victim_disclosure: str
    summary_uz: str | None
    summary_source: str | None
    first_seen_at: dt.datetime
    last_seen_at: dt.datetime
    telegram: bool = False  # at least one report comes from a Telegram connector
    onion: bool = False  # at least one report comes from an onion leak-site listing (never published, never to an LLM)


class IncidentItemOut(BaseModel):
    """One report of an incident (masked fields only)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_key: str
    title: str
    snippet: str
    canonical_url: str | None
    language: str | None
    published_at: dt.datetime | None
    fetched_at: dt.datetime
    status: str
    countries: list[str]
    category: str | None
    severity: str | None
    is_claim: bool | None
    classifier: str | None
    contains_personal_data: bool
    connector: str
    has_media: bool
    media: list[MediaOut] = []  # stage 5: derived fields of the item's analysed images


class IncidentSourceOut(BaseModel):
    key: str
    name: str
    connector: str
    reliability: str
    source_type: str | None
    source_family: str | None
    publication_policy: str | None


class CveLinkOut(BaseModel):
    cve_id: str
    known: bool
    kev: bool


class IncidentDetailOut(IncidentOut):
    iocs: list[dict[str, str]]
    mentions: list[str]
    confidence_breakdown: list[dict[str, Any]]
    cve_links: list[CveLinkOut]
    claimed_victim: str | None  # masked; shown only with regional:review or when victim_disclosure is "named"
    review_note: str | None
    reviewed_by: uuid.UUID | None
    reviewed_at: dt.datetime | None
    items: list[IncidentItemOut]
    sources: list[IncidentSourceOut]


class IncidentReview(_Body):
    action: Literal["relevant", "irrelevant"]
    note: Note | None = None


# --------------------------------------------------------------------------- publication (stage 3)

PublishDecision = Literal["auto", "auto_labeled", "review", "never"]
PublicationKind = Literal["post", "update", "digest"]
PublicationStatus = Literal["pending", "sent", "retrying", "failed", "dead"]
SummaryText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=1200)]


class ReviewItemOut(IncidentOut):
    """An incident waiting in the publication review queue, with a plain-text preview of the post."""

    publish_decision: str | None
    publish_review: str | None
    pending_kind: Literal["post", "update"]
    claimed_victim: str | None  # masked; the queue is for regional:review principals
    victim_may_be_named: bool  # victim_disclosure = named would show the organization (A-B or >= 2 families)
    preview: str


class PublishApprove(_Body):
    note: Note | None = None
    victim_disclosure: Literal["named", "sector_only"] | None = None


class PublishReject(_Body):
    note: Note | None = None


class SummaryEdit(_Body):
    summary_uz: SummaryText

    @field_validator("summary_uz")
    @classmethod
    def _printable(cls, value: str) -> str:
        if any(ord(ch) < 32 and ch not in "\n" for ch in value):
            raise ValueError("summary_uz must not contain control characters")
        return value


class PublishDecisionOut(BaseModel):
    incident_id: uuid.UUID
    publish_decision: str
    publish_review: str | None
    victim_disclosure: str
    summary_uz: str | None
    summary_source: str | None
    publishing_enabled: bool
    scheduled: Literal["post", "digest", "held", "none"]  # held: publishing is off; none: rejected / never


class PublicationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID | None
    channel_id: uuid.UUID | None
    channel_name: str | None = None
    kind: str
    status: str
    decision: str | None
    attempts: int
    next_attempt_at: dt.datetime | None
    sent_at: dt.datetime | None
    telegram_message_id: int | None
    reply_to_message_id: int | None
    last_error: str | None
    digest_date: dt.date | None
    incident_count: int = 0
    created_at: dt.datetime


class LlmUsageOut(BaseModel):
    calls: int
    prompt_tokens: int
    output_tokens: int
    errors: int
    cache_hits: int


class LlmStatusOut(BaseModel):
    enabled: bool
    provider: str
    model: str
    configured: bool  # SENTINEL_REGIONAL_LLM_URL is set
    reachable: bool
    model_present: bool
    version: str | None
    error: str | None
    today: LlmUsageOut
    max_daily_calls: int
    cap_reached: bool
    telegram_content_allowed: bool


class TelegramFloodWaitOut(BaseModel):
    seconds: int
    at: dt.datetime
    source_key: str | None


class TelegramStatusOut(BaseModel):
    """MTProto reader state. Never the phone number, the api_hash, the session or a login code."""

    api_credentials_present: bool
    session_present: bool
    account_first_name: str | None
    logged_in_at: dt.datetime | None
    last_flood_wait: TelegramFloodWaitOut | None
    web_sources_enabled: int
    mtproto_sources_enabled: int
    login_command: str = "make telegram-login"


# --------------------------------------------------------------------------- settings


class Thresholds(_Body):
    immediate_min_severity: Severity
    region_min_score: int = Field(ge=1, le=100)
    region_borderline_score: int | None = Field(default=None, ge=1, le=100)  # default: half of the minimum

    @model_validator(mode="after")
    def _borderline(self) -> Thresholds:
        if self.region_borderline_score is None:
            self.region_borderline_score = max(1, self.region_min_score // 2)
        elif self.region_borderline_score > self.region_min_score:
            raise ValueError("region_borderline_score must not exceed region_min_score")
        return self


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
    daily_budget_usd: float = Field(ge=0, le=10_000)  # kept for future paid providers; unused by Ollama
    provider: LlmProvider = "ollama"
    model: ModelName | None = None  # None: SENTINEL_REGIONAL_LLM_MODEL
    max_daily_calls: int = Field(default=500, ge=1, le=20_000)


class LlmSettingsOut(BaseModel):
    enabled: bool
    telegram_content_allowed: bool
    daily_budget_usd: float
    telegram_legal_ref: str | None = None
    provider: str = "ollama"
    model: str | None = None
    max_daily_calls: int = 500


class PublishingOut(BaseModel):
    enabled: bool
    enabled_at: dt.datetime | None = None
    auto_llm_summary: bool = False


class PublishingIn(_Body):
    """``PUT /regional/settings/publishing``: the publishing switch (off by default; audited) and the opt-in for LLM
    summaries in posts no analyst approved (``auto_llm_summary``, off by default; ``None`` keeps the current value)."""

    enabled: bool
    auto_llm_summary: bool | None = None


class SettingsOut(BaseModel):
    publication_policy_by_reliability: dict[str, str]
    thresholds: dict[str, Any]
    digest: dict[str, Any]
    global_critical_enabled: bool
    llm: LlmSettingsOut
    publishing: PublishingOut = PublishingOut(enabled=False)
    media: MediaSettingsOut = MediaSettingsOut()
    updated_by: uuid.UUID | None
    updated_at: dt.datetime


class OverviewWindowOut(BaseModel):
    """Incidents with activity (``last_seen_at``) in the last ``days`` days, without those reviewed as irrelevant
    (the feed's default). An incident counts once per country it names; ``without_country`` counts the rest."""

    days: int
    since: dt.datetime
    total: int
    without_country: int
    by_country: dict[str, int]
    by_category: dict[str, int]
    by_severity: dict[str, int]


class PipelineOut(BaseModel):
    """The Module 8 switches for the overview card, read from the settings row and the enabled sources (whether a
    worker or a compose profile is running is not visible to the API). All off on a fresh install."""

    llm_enabled: bool
    media_enabled: bool
    vision_enabled: bool
    publishing_enabled: bool
    telegram_sources_enabled: int
    onion_sources_enabled: int


class OverviewOut(BaseModel):
    generated_at: dt.datetime
    windows: list[OverviewWindowOut]
    pipeline: PipelineOut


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
