"""Module 8 (Central Asia threat feed) tables: source registry, candidates, dictionary, masked items, settings.

Sources themselves are ``feed_sources`` rows with ``module = 'regional'`` (one connector type, many sources); the
registry-specific fields live 1:1 in ``regional_source_profiles``. ``regional_items`` only ever holds masked text
(``app.core.redact``); raw published text is never stored.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import (
    CHAR,
    BigInteger,
    CheckConstraint,
    Date,
    ForeignKey,
    Identity,
    Index,
    SmallInteger,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CIDR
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
ITEM_STATUSES = ("new", "filtered_out", "candidate", "classified", "review", "published", "rejected")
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
LEGAL_REF_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9 ._:/#()-]*$"
MAX_LEGAL_REF = 64
MAX_TITLE = 500
MAX_SNIPPET = 1000
MAX_SUMMARY = 1200
MAX_NOTE = 500

_COUNTRY_ARRAY = "ARRAY[" + ", ".join(f"'{c}'" for c in COUNTRIES) + "]::text[]"

DEFAULT_PUBLICATION_POLICY_BY_RELIABILITY = {
    "A": "auto",
    "B": "auto",
    "C": "auto_labeled",
    "D": "auto_labeled",
    "E": "review",
    "F": "review",
}
DEFAULT_THRESHOLDS = {"immediate_min_severity": "high", "region_min_score": 40}
DEFAULT_DIGEST = {"time": "09:00", "timezone": "Asia/Tashkent", "enabled": True}
DEFAULT_LLM = {"enabled": False, "telegram_content_allowed": False, "daily_budget_usd": 0}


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
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    __table_args__ = (
        UniqueConstraint("kind", "normalized", "country", postgresql_nulls_not_distinct=True),
        enum_check("kind", TERM_KINDS),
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
    incident_id: Mapped[uuid.UUID | None]  # regional_incidents arrive in Stage 2 (no FK yet)
    processing_record_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("processing_records.id"))
    retention_until: Mapped[dt.datetime | None]

    __table_args__ = (
        enum_check("status", ITEM_STATUSES),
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
        server_default=text("""'{"immediate_min_severity": "high", "region_min_score": 40}'::jsonb"""),
    )
    digest: Mapped[dict[str, Any]] = mapped_column(
        default=lambda: dict(DEFAULT_DIGEST),
        server_default=text("""'{"time": "09:00", "timezone": "Asia/Tashkent", "enabled": true}'::jsonb"""),
    )
    global_critical_enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    llm: Mapped[dict[str, Any]] = mapped_column(
        default=lambda: dict(DEFAULT_LLM),
        server_default=text(
            """'{"enabled": false, "telegram_content_allowed": false, "daily_budget_usd": 0}'::jsonb"""
        ),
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
