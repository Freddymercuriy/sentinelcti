"""Module 8 (Central Asia threat feed) tables: source registry, candidates, dictionary, masked items, incidents,
settings, the local-LLM cache/usage counters and the derived results of image analysis (``regional_media``).

Sources themselves are ``feed_sources`` rows with ``module = 'regional'`` (one connector type, many sources); the
registry-specific fields live 1:1 in ``regional_source_profiles``. ``regional_items`` and ``regional_incidents`` only
ever hold masked text (``app.core.redact``); raw published text is never stored. ``llm_cache`` holds model outputs
for masked inputs (keyed by a hash, never the input itself). ``regional_media`` keeps what was derived from an image
(masked OCR text, the validated vision answer, a personal-data flag); the image itself lives at most 7 days in the
media worker's quarantine volume and is never served.
"""

from __future__ import annotations

import datetime as dt
import uuid
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    CHAR,
    BigInteger,
    CheckConstraint,
    Date,
    ForeignKey,
    Identity,
    Index,
    Integer,
    Numeric,
    SmallInteger,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CIDR, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.alerting import SEVERITIES
from app.models.base import Base, TimestampMixin, enum_check, utcnow, uuid_pk
from app.models.intel import REGIONAL_CONNECTOR_KEYS, SOURCE_KEY_PATTERN

COUNTRIES = ("UZ", "KZ", "KG", "TJ", "TM")
SOURCE_TYPES = (
    "cert",
    "regulator",
    "vendor_research",
    "news",
    "regional_media",
    "aggregator",
    "telegram_channel",
    "onion_site",
)
PUBLICATION_POLICIES = ("auto", "auto_labeled", "review", "never")
CANDIDATE_STATUSES = ("proposed", "approved", "rejected")
TERM_KINDS = ("country", "city", "tld", "org", "actor", "campaign", "keyword")
SOURCED_TERM_KINDS = ("actor", "campaign")  # need an evidence URL (source_ref)
SCRIPTS = ("latn", "cyrl")
# new -> relevant | needs_review (both always carry an incident) | deleted (irrelevant: only a tombstone remains).
# relevant -> published when a post or update of its incident is sent (app.regional.publish.sender, RG-03c);
# relevant | needs_review -> rejected when an analyst reviews the incident as irrelevant.
ITEM_STATUSES = ("new", "relevant", "needs_review", "published", "rejected")
ITEM_CATEGORIES = (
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
)
RELIABILITY_GRADES = ("A", "B", "C", "D", "E", "F")
VICTIM_DISCLOSURES = ("named", "sector_only")
REVIEW_STATUSES = ("unreviewed", "relevant", "irrelevant")
SUMMARY_SOURCES = ("llm", "template", "analyst")
PUBLISH_REVIEWS = ("approved", "rejected")
PUBLICATION_KINDS = ("post", "update", "digest")
PUBLICATION_STATUSES = ("pending", "sent", "retrying", "failed", "dead")
MAX_PUBLICATION_ERROR = 500
LEGAL_REF_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9 ._:/#()-]*$"
MAX_LEGAL_REF = 64
MAX_TITLE = 500
MAX_SNIPPET = 1000
MAX_SUMMARY = 1200
MAX_NOTE = 500
MAX_VICTIM = 300
MAX_CLASSIFY_NOTE = 64
MAX_MEDIA = 10
# Stage 5 (image analysis, ``app.regional.media``)
MAX_MEDIA_URLS = 4  # image URLs kept on an item until the media worker claims them
MAX_MEDIA_URL = 2048
MEDIA_STATUSES = ("queued", "processing", "done", "rejected", "failed")
IMAGE_KINDS = ("screenshot_leak_claim", "defacement", "phishing_page", "document", "chart", "other")
IMAGE_MIME_TYPES = ("image/jpeg", "image/png", "image/webp")
MAX_OCR_TEXT = 4000
MAX_MEDIA_NOTE = 64

_COUNTRY_ARRAY = "ARRAY[" + ", ".join(f"'{c}'" for c in COUNTRIES) + "]::text[]"

DEFAULT_PUBLICATION_POLICY_BY_RELIABILITY = {
    "A": "auto",
    "B": "auto",
    "C": "auto_labeled",
    "D": "auto_labeled",
    "E": "review",
    "F": "review",
}
DEFAULT_THRESHOLDS = {"immediate_min_severity": "high", "region_min_score": 40, "region_borderline_score": 20}
DEFAULT_DIGEST = {"time": "09:00", "timezone": "Asia/Tashkent", "enabled": True}
# Owner default (2026-12-02): nothing is published until an admin turns publishing on.
DEFAULT_PUBLISHING = {"enabled": False}
# Owner default (stage 5): no image is fetched until an admin turns media analysis on; the vision LLM is a second,
# separate switch (also off).
DEFAULT_MEDIA = {"enabled": False, "vision_enabled": False}
# model None = the deployment default (SENTINEL_REGIONAL_LLM_MODEL); daily_budget_usd is kept for future paid providers
DEFAULT_LLM = {
    "enabled": False,
    "telegram_content_allowed": False,
    "daily_budget_usd": 0,
    "provider": "ollama",
    "model": None,
    "max_daily_calls": 500,
}


def _countries_subset(column: str) -> CheckConstraint:
    return CheckConstraint(f"{column} <@ {_COUNTRY_ARRAY}", name=f"{column}_known")


def _legal_ref_check() -> CheckConstraint:
    return CheckConstraint(
        f"char_length(legal_ref) BETWEEN 2 AND {MAX_LEGAL_REF} AND legal_ref ~ '{LEGAL_REF_PATTERN}'",
        name="legal_ref_format",
    )


class RegionalSourceProfile(TimestampMixin, Base):
    """Registry fields of a regional ``feed_sources`` row (1:1). Created only when an admin approves a source."""

    __tablename__ = "regional_source_profiles"

    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("feed_sources.id", ondelete="CASCADE"), primary_key=True)
    source_type: Mapped[str]
    country_focus: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    language: Mapped[str | None]
    publication_policy: Mapped[str]
    legal_ref: Mapped[str]
    approved_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    approved_at: Mapped[dt.datetime]
    source_family: Mapped[str]
    attribution: Mapped[str | None]
    notes: Mapped[str | None]

    __table_args__ = (
        enum_check("source_type", SOURCE_TYPES),
        enum_check("publication_policy", PUBLICATION_POLICIES),
        _countries_subset("country_focus"),
        _legal_ref_check(),
        CheckConstraint("char_length(source_family) BETWEEN 1 AND 64", name="source_family_length"),
        CheckConstraint(f"char_length(notes) <= {MAX_NOTE}", name="notes_length"),
    )


class RegionalSourceCandidate(TimestampMixin, Base):
    """A verified, not yet approved source proposal. Approval creates the ``feed_sources`` row and its profile."""

    __tablename__ = "regional_source_candidates"

    id: Mapped[uuid.UUID] = uuid_pk()
    key: Mapped[str] = mapped_column(unique=True)
    name: Mapped[str]
    url: Mapped[str]
    connector: Mapped[str]
    source_type: Mapped[str]
    country_focus: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    language: Mapped[str | None]
    suggested_reliability: Mapped[str] = mapped_column(String(1))
    evidence_url: Mapped[str | None]
    rationale: Mapped[str | None]
    status: Mapped[str] = mapped_column(default="proposed", server_default=text("'proposed'"))
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    decided_at: Mapped[dt.datetime | None]
    decision_note: Mapped[str | None]
    source_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("feed_sources.id", ondelete="SET NULL"))

    __table_args__ = (
        CheckConstraint(f"key ~ '{SOURCE_KEY_PATTERN}'", name="key_format"),
        enum_check("connector", REGIONAL_CONNECTOR_KEYS),
        enum_check("source_type", SOURCE_TYPES),
        enum_check("suggested_reliability", RELIABILITY_GRADES),
        enum_check("status", CANDIDATE_STATUSES),
        _countries_subset("country_focus"),
        CheckConstraint(f"char_length(rationale) <= {MAX_NOTE}", name="rationale_length"),
        CheckConstraint(f"char_length(decision_note) <= {MAX_NOTE}", name="decision_note_length"),
        CheckConstraint("status <> 'approved' OR source_id IS NOT NULL", name="approved_has_source"),
        CheckConstraint("connector <> 'onion'", name="no_onion_candidates"),  # onion sources are never proposed
    )


class RegionalDictionaryTerm(TimestampMixin, Base):
    """A term of the deterministic region matcher (``app.regional.dictionary``)."""

    __tablename__ = "regional_dictionary_terms"

    id: Mapped[uuid.UUID] = uuid_pk()
    kind: Mapped[str]
    value: Mapped[str]
    normalized: Mapped[str]
    country: Mapped[str | None]
    lang: Mapped[str | None]
    script: Mapped[str | None]
    weight: Mapped[int] = mapped_column(SmallInteger, default=50, server_default=text("50"))
    sector: Mapped[str | None]
    aliases: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    source_ref: Mapped[str | None]
    category: Mapped[str | None]  # keyword terms only: the incident category the keyword points to
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    __table_args__ = (
        UniqueConstraint("kind", "normalized", "country", postgresql_nulls_not_distinct=True),
        enum_check("kind", TERM_KINDS),
        enum_check("category", ITEM_CATEGORIES, nullable=True),
        CheckConstraint("category IS NULL OR kind = 'keyword'", name="category_keyword_only"),
        enum_check("country", COUNTRIES, nullable=True),
        enum_check("script", SCRIPTS, nullable=True),
        CheckConstraint("weight BETWEEN 1 AND 100", name="weight_range"),
        CheckConstraint("char_length(value) BETWEEN 1 AND 200", name="value_length"),
        CheckConstraint("char_length(normalized) BETWEEN 1 AND 200", name="normalized_length"),
        CheckConstraint(
            "kind NOT IN ('actor', 'campaign') OR source_ref IS NOT NULL", name="sourced_terms_need_source_ref"
        ),
        Index("ix_regional_dictionary_terms_kind_enabled", "kind", "enabled"),
    )


class RegionalItem(TimestampMixin, Base):
    """One collected report, masked before storage. ``title``/``snippet`` never contain raw text."""

    __tablename__ = "regional_items"

    id: Mapped[uuid.UUID] = uuid_pk()
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("feed_sources.id", ondelete="CASCADE"))
    run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("feed_runs.id", ondelete="SET NULL"))
    external_id: Mapped[str | None]
    canonical_url: Mapped[str | None]
    url_sha256: Mapped[str | None] = mapped_column(CHAR(64))
    title: Mapped[str]
    snippet: Mapped[str] = mapped_column(default="", server_default=text("''"))
    language: Mapped[str | None]
    published_at: Mapped[dt.datetime | None]
    fetched_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())
    last_seen_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())
    content_sha256: Mapped[str] = mapped_column(CHAR(64))
    simhash: Mapped[int | None] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(default="new", server_default=text("'new'"))
    region_hits: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    countries: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    category: Mapped[str | None]
    severity: Mapped[str | None]
    sectors: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    actors: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    cves: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    is_claim: Mapped[bool | None]
    confidence: Mapped[int | None] = mapped_column(SmallInteger)
    summary_uz: Mapped[str | None]
    classifier: Mapped[str | None]
    contains_personal_data: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    redaction_counts: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    claimed_victim: Mapped[str | None]  # masked; organizations only (structured claim sources such as ransomware.live)
    iocs: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    mentions: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    classify_note: Mapped[str | None]  # a reason code (e.g. llm_timeout), never text from the item
    # Telegram posts: whether the post had attachments, and sha256 of each attachment's file metadata (never the
    # file itself; media are not downloaded)
    has_media: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    # Telegram MTProto posts: sha256 of each attachment's file metadata (never downloaded). Items whose images were
    # analysed (stage 5): sha256 of each image file, the key of ``regional_media``.
    media_sha256: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    # Image URLs (stage 5) waiting for the media worker: kept only while media analysis is on, claimed (emptied) by
    # the intake task. Telegram CDN or the source's own/allowed hosts only (``app.regional.media.policy``).
    media_urls: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    incident_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("regional_incidents.id", ondelete="SET NULL"))
    processing_record_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("processing_records.id"))
    retention_until: Mapped[dt.datetime | None]

    __table_args__ = (
        enum_check("status", ITEM_STATUSES),
        CheckConstraint(f"char_length(claimed_victim) <= {MAX_VICTIM}", name="claimed_victim_length"),
        CheckConstraint(f"char_length(classify_note) <= {MAX_CLASSIFY_NOTE}", name="classify_note_length"),
        CheckConstraint("jsonb_typeof(iocs) = 'array'", name="iocs_array"),
        CheckConstraint("jsonb_typeof(mentions) = 'array'", name="mentions_array"),
        CheckConstraint(f"cardinality(media_sha256) <= {MAX_MEDIA}", name="media_sha256_count"),
        CheckConstraint(f"cardinality(media_urls) <= {MAX_MEDIA_URLS}", name="media_urls_count"),
        enum_check("category", ITEM_CATEGORIES, nullable=True),
        enum_check("severity", SEVERITIES, nullable=True),
        _countries_subset("countries"),
        CheckConstraint(f"char_length(title) <= {MAX_TITLE}", name="title_length"),
        CheckConstraint(f"char_length(snippet) <= {MAX_SNIPPET}", name="snippet_length"),
        CheckConstraint(f"char_length(summary_uz) <= {MAX_SUMMARY}", name="summary_length"),
        CheckConstraint("confidence BETWEEN 0 AND 100", name="confidence_range"),
        CheckConstraint("url_sha256 ~ '^[0-9a-f]{64}$'", name="url_sha256_hex"),
        CheckConstraint("content_sha256 ~ '^[0-9a-f]{64}$'", name="content_sha256_hex"),
        Index(
            "uq_regional_items_source_external_id",
            "source_id",
            "external_id",
            unique=True,
            postgresql_where=text("external_id IS NOT NULL"),
        ),
        Index(
            "uq_regional_items_source_url_sha256",
            "source_id",
            "url_sha256",
            unique=True,
            postgresql_where=text("url_sha256 IS NOT NULL"),
        ),
        Index("ix_regional_items_status_fetched", "status", "fetched_at"),
        Index("ix_regional_items_fetched_id", "fetched_at", "id"),
        Index("ix_regional_items_published_at", "published_at"),
        Index("ix_regional_items_countries", "countries", postgresql_using="gin"),
        Index("ix_regional_items_retention_until", "retention_until"),
        Index("ix_regional_items_incident_id", "incident_id"),
        Index("ix_regional_items_url_sha256", "url_sha256"),
    )


class RegionalItemTombstone(Base):
    """Hashes of items that were not relevant (no text): stops re-processing for 14 days."""

    __tablename__ = "regional_item_tombstones"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("feed_sources.id", ondelete="CASCADE"))
    url_sha256: Mapped[str | None] = mapped_column(CHAR(64))
    content_sha256: Mapped[str] = mapped_column(CHAR(64))
    seen_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())

    __table_args__ = (
        Index("ix_regional_item_tombstones_source_url", "source_id", "url_sha256"),
        Index("ix_regional_item_tombstones_content", "content_sha256"),
        Index("ix_regional_item_tombstones_seen_at", "seen_at"),
    )


class RegionalSettings(Base):
    """Single row (``id = 1``) of module-wide settings, edited through ``PUT /regional/settings``."""

    __tablename__ = "regional_settings"

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, default=1)
    publication_policy_by_reliability: Mapped[dict[str, Any]] = mapped_column(
        default=lambda: dict(DEFAULT_PUBLICATION_POLICY_BY_RELIABILITY),
        server_default=text(
            """'{"A": "auto", "B": "auto", "C": "auto_labeled", "D": "auto_labeled", "E": "review", """
            """"F": "review"}'::jsonb"""
        ),
    )
    thresholds: Mapped[dict[str, Any]] = mapped_column(
        default=lambda: dict(DEFAULT_THRESHOLDS),
        server_default=text(
            """'{"immediate_min_severity": "high", "region_min_score": 40, "region_borderline_score": 20}'::jsonb"""
        ),
    )
    digest: Mapped[dict[str, Any]] = mapped_column(
        default=lambda: dict(DEFAULT_DIGEST),
        server_default=text("""'{"time": "09:00", "timezone": "Asia/Tashkent", "enabled": true}'::jsonb"""),
    )
    global_critical_enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    llm: Mapped[dict[str, Any]] = mapped_column(
        default=lambda: dict(DEFAULT_LLM),
        server_default=text(
            """'{"enabled": false, "telegram_content_allowed": false, "daily_budget_usd": 0, "provider": "ollama", """
            """"model": null, "max_daily_calls": 500}'::jsonb"""
        ),
    )
    publishing: Mapped[dict[str, Any]] = mapped_column(
        default=lambda: dict(DEFAULT_PUBLISHING), server_default=text("""'{"enabled": false}'::jsonb""")
    )
    media: Mapped[dict[str, Any]] = mapped_column(
        default=lambda: dict(DEFAULT_MEDIA),
        server_default=text("""'{"enabled": false, "vision_enabled": false}'::jsonb"""),
    )
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now(), onupdate=utcnow)

    __table_args__ = (CheckConstraint("id = 1", name="single_row"),)


class IpCountryRange(Base):
    """RIPE delegated-extended ranges for UZ/KZ/KG/TJ/TM only (``app.regional.ipcountry``; refresh not scheduled)."""

    __tablename__ = "ip_country_ranges"

    cidr: Mapped[str] = mapped_column(CIDR, primary_key=True)
    country: Mapped[str]
    source_date: Mapped[dt.date] = mapped_column(Date)

    __table_args__ = (
        enum_check("country", COUNTRIES),
        Index("ix_ip_country_ranges_cidr_gist", "cidr", postgresql_using="gist", postgresql_ops={"cidr": "inet_ops"}),
    )


class RegionalIncident(TimestampMixin, Base):
    """One real-world event, clustered from one or more items (``app.regional.pipeline.dedupe``).

    ``title`` and ``claimed_victim`` are masked; ``victim_disclosure`` defaults to ``sector_only`` (the UI and the
    publication flow name the sector, not the organization). ``confidence`` is the noisy-OR of the best item per
    independent ``source_family`` (``confidence_breakdown`` lists them). A global-critical incident comes from a
    CISA KEV addition (``vuln.kev_added``) and has no items.
    """

    __tablename__ = "regional_incidents"

    id: Mapped[uuid.UUID] = uuid_pk()
    title: Mapped[str]
    category: Mapped[str] = mapped_column(default="other", server_default=text("'other'"))
    severity: Mapped[str] = mapped_column(default="low", server_default=text("'low'"))
    countries: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    sectors: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    actors: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    cves: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    iocs: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    mentions: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    claimed_victim: Mapped[str | None]
    victim_key: Mapped[str | None] = mapped_column(CHAR(64))  # sha256 of the normalized masked victim (clustering)
    victim_disclosure: Mapped[str] = mapped_column(default="sector_only", server_default=text("'sector_only'"))
    confidence: Mapped[Decimal] = mapped_column(Numeric(4, 3), default=Decimal(0), server_default=text("0"))
    confidence_breakdown: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    source_count: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    independent_source_count: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    is_claim: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    global_critical: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    review_status: Mapped[str] = mapped_column(default="unreviewed", server_default=text("'unreviewed'"))
    review_note: Mapped[str | None]
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reviewed_at: Mapped[dt.datetime | None]
    summary_uz: Mapped[str | None]
    summary_source: Mapped[str | None]
    # Publication (stage 3, ``app.regional.publish``): the last policy decision, and the review-queue verdict
    publish_decision: Mapped[str | None]
    publish_review: Mapped[str | None]
    publish_review_note: Mapped[str | None]
    publish_reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    publish_reviewed_at: Mapped[dt.datetime | None]
    first_seen_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())
    last_seen_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())
    retention_until: Mapped[dt.datetime | None]

    __table_args__ = (
        enum_check("publish_decision", PUBLICATION_POLICIES, nullable=True),
        enum_check("publish_review", PUBLISH_REVIEWS, nullable=True),
        CheckConstraint(f"char_length(publish_review_note) <= {MAX_NOTE}", name="publish_review_note_length"),
        Index("ix_regional_incidents_publish_queue", "publish_decision", "last_seen_at"),
        enum_check("category", ITEM_CATEGORIES),
        enum_check("severity", SEVERITIES),
        enum_check("victim_disclosure", VICTIM_DISCLOSURES),
        enum_check("review_status", REVIEW_STATUSES),
        enum_check("summary_source", SUMMARY_SOURCES, nullable=True),
        _countries_subset("countries"),
        CheckConstraint(f"char_length(title) BETWEEN 1 AND {MAX_TITLE}", name="title_length"),
        CheckConstraint(f"char_length(claimed_victim) <= {MAX_VICTIM}", name="claimed_victim_length"),
        CheckConstraint(f"char_length(summary_uz) <= {MAX_SUMMARY}", name="summary_length"),
        CheckConstraint(f"char_length(review_note) <= {MAX_NOTE}", name="review_note_length"),
        CheckConstraint("confidence BETWEEN 0 AND 1", name="confidence_range"),
        CheckConstraint("source_count >= 0 AND independent_source_count >= 0", name="source_counts"),
        CheckConstraint("independent_source_count <= source_count", name="independent_le_sources"),
        CheckConstraint("victim_key ~ '^[0-9a-f]{64}$'", name="victim_key_hex"),
        CheckConstraint("jsonb_typeof(iocs) = 'array'", name="iocs_array"),
        CheckConstraint("jsonb_typeof(mentions) = 'array'", name="mentions_array"),
        CheckConstraint("jsonb_typeof(confidence_breakdown) = 'array'", name="confidence_breakdown_array"),
        Index("ix_regional_incidents_last_seen_id", "last_seen_at", "id"),
        Index("ix_regional_incidents_review_last_seen", "review_status", "last_seen_at"),
        Index("ix_regional_incidents_category", "category"),
        Index("ix_regional_incidents_severity", "severity"),
        Index("ix_regional_incidents_countries", "countries", postgresql_using="gin"),
        Index("ix_regional_incidents_cves", "cves", postgresql_using="gin"),
        Index("ix_regional_incidents_iocs", "iocs", postgresql_using="gin", postgresql_ops={"iocs": "jsonb_path_ops"}),
        Index("ix_regional_incidents_victim_key", "victim_key", "last_seen_at"),
        Index(
            "ix_regional_incidents_global_critical",
            "last_seen_at",
            postgresql_where=text("global_critical"),
        ),
        Index("ix_regional_incidents_retention_until", "retention_until"),
    )


class RegionalPublication(TimestampMixin, Base):
    """Publication log of the Telegram channel feed (``app.regional.publish``): one row per post, update or digest.

    Never written to ``alerts`` or ``notifications``. ``incident_id`` and ``channel_id`` survive the deletion of the
    incident or channel as NULL, so the log keeps its own retention (data class ``regional_publications``).
    ``snapshot`` holds the facts that were published (severity, claim state, source counts; for a digest the
    incident ids), never text. ``last_error`` is sanitized and never contains the bot token.
    """

    __tablename__ = "regional_publications"

    id: Mapped[uuid.UUID] = uuid_pk()
    incident_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("regional_incidents.id", ondelete="SET NULL"))
    channel_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("notification_channels.id", ondelete="SET NULL"))
    kind: Mapped[str]
    status: Mapped[str] = mapped_column(default="pending", server_default=text("'pending'"))
    decision: Mapped[str | None]
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    next_attempt_at: Mapped[dt.datetime | None]
    sent_at: Mapped[dt.datetime | None]
    telegram_message_id: Mapped[int | None] = mapped_column(BigInteger)
    reply_to_message_id: Mapped[int | None] = mapped_column(BigInteger)
    last_error: Mapped[str | None]
    digest_date: Mapped[dt.date | None] = mapped_column(Date)
    snapshot: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))

    __table_args__ = (
        enum_check("kind", PUBLICATION_KINDS),
        enum_check("status", PUBLICATION_STATUSES),
        enum_check("decision", PUBLICATION_POLICIES, nullable=True),
        CheckConstraint("attempts >= 0", name="attempts_non_negative"),
        CheckConstraint(f"char_length(last_error) <= {MAX_PUBLICATION_ERROR}", name="last_error_length"),
        CheckConstraint("(kind = 'digest') = (digest_date IS NOT NULL)", name="digest_date_iff_digest"),
        CheckConstraint("kind <> 'update' OR reply_to_message_id IS NOT NULL", name="update_has_reply_to"),
        CheckConstraint("jsonb_typeof(snapshot) = 'object'", name="snapshot_object"),
        Index(
            "uq_regional_publications_post",
            "incident_id",
            "channel_id",
            unique=True,
            postgresql_where=text("kind = 'post'"),
        ),
        Index(
            "uq_regional_publications_digest",
            "channel_id",
            "digest_date",
            unique=True,
            postgresql_where=text("kind = 'digest'"),
        ),
        Index("ix_regional_publications_due", "status", "next_attempt_at"),
        Index("ix_regional_publications_created_id", "created_at", "id"),
        Index("ix_regional_publications_incident_id", "incident_id"),
    )


class RegionalMedia(Base):
    """What was derived from one image attached to a report (``app.regional.media``), keyed by the image's sha256.

    The image is fetched only while ``regional_settings.media.enabled`` is on, re-encoded to a metadata-free PNG in
    a resource-limited child process and kept in the media worker's quarantine volume (``stored_path``, relative to
    ``SENTINEL_REGIONAL_MEDIA_DIR``) until ``stored_until`` (at most 7 days, data class ``regional_media_files``).
    It is never served. ``ocr_text`` is masked (``app.core.redact``). When the OCR text looks like an identity
    document or a list of people, ``contains_personal_data`` is set, the file is deleted at once, nothing goes to an
    LLM and the item goes to review. ``vision`` holds the post-validated vision answer (no image, no prompt).
    ``item_id`` is the item that first brought the image; other items with the same image list its sha256 in
    ``regional_items.media_sha256``. Derived rows follow data class ``regional_media_derived`` (180 days).
    """

    __tablename__ = "regional_media"

    sha256: Mapped[str] = mapped_column(CHAR(64), primary_key=True)
    item_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("regional_items.id", ondelete="SET NULL"))
    mime: Mapped[str]
    width: Mapped[int | None] = mapped_column(Integer)
    height: Mapped[int | None] = mapped_column(Integer)
    stored_path: Mapped[str | None]
    stored_until: Mapped[dt.datetime | None]
    ocr_text: Mapped[str | None]
    ocr_langs: Mapped[str | None]
    image_kind: Mapped[str | None]
    vision: Mapped[dict[str, Any] | None]
    contains_personal_data: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    status: Mapped[str] = mapped_column(default="queued", server_default=text("'queued'"))
    note: Mapped[str | None]  # a reason code (e.g. decode_bomb, ocr_timeout, mrz), never text from the image
    created_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())
    updated_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now(), onupdate=utcnow)

    __table_args__ = (
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="sha256_hex"),
        enum_check("mime", IMAGE_MIME_TYPES),
        enum_check("status", MEDIA_STATUSES),
        enum_check("image_kind", IMAGE_KINDS, nullable=True),
        CheckConstraint("width > 0 AND height > 0", name="dimensions_positive"),
        CheckConstraint(f"char_length(ocr_text) <= {MAX_OCR_TEXT}", name="ocr_text_length"),
        CheckConstraint(f"char_length(note) <= {MAX_MEDIA_NOTE}", name="note_length"),
        CheckConstraint("stored_path ~ '^[a-z]+/[0-9a-f]{64}[.][a-z]{3,4}$'", name="stored_path_format"),
        CheckConstraint("stored_path IS NULL OR stored_until IS NOT NULL", name="stored_has_deadline"),
        CheckConstraint("NOT contains_personal_data OR stored_path IS NULL", name="personal_data_not_stored"),
        CheckConstraint("vision IS NULL OR jsonb_typeof(vision) = 'object'", name="vision_object"),
        Index("ix_regional_media_item_id", "item_id"),
        Index("ix_regional_media_status_updated", "status", "updated_at"),
        Index("ix_regional_media_stored_until", "stored_until", postgresql_where=text("stored_path IS NOT NULL")),
        Index("ix_regional_media_created_at", "created_at"),
    )


class LlmCache(Base):
    """Validated LLM results keyed by ``sha256(prompt_version|provider|model|masked input)`` (no input stored)."""

    __tablename__ = "llm_cache"

    key: Mapped[str] = mapped_column(CHAR(64), primary_key=True)
    result: Mapped[dict[str, Any]]
    created_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())
    expires_at: Mapped[dt.datetime]

    __table_args__ = (
        CheckConstraint("key ~ '^[0-9a-f]{64}$'", name="key_hex"),
        Index("ix_llm_cache_expires_at", "expires_at"),
    )


class LlmUsageDaily(Base):
    """Per-day (UTC) LLM call counters: the daily cap (``regional_settings.llm.max_daily_calls``) reads ``calls``."""

    __tablename__ = "llm_usage_daily"

    day: Mapped[dt.date] = mapped_column(Date, primary_key=True)
    provider: Mapped[str] = mapped_column(primary_key=True)
    model: Mapped[str] = mapped_column(primary_key=True)
    calls: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    prompt_tokens: Mapped[int] = mapped_column(BigInteger, default=0, server_default=text("0"))
    output_tokens: Mapped[int] = mapped_column(BigInteger, default=0, server_default=text("0"))
    errors: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    cache_hits: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))

    __table_args__ = (
        CheckConstraint(
            "calls >= 0 AND prompt_tokens >= 0 AND output_tokens >= 0 AND errors >= 0 AND cache_hits >= 0",
            name="counters_non_negative",
        ),
    )
