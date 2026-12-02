"""Module 1 tables: feed sources/runs, IOCs + sightings, allowlist, vulnerabilities, ATT&CK techniques."""

from __future__ import annotations

import datetime as dt
import hashlib
import re
import uuid
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    Date,
    ForeignKey,
    Index,
    LargeBinary,
    Numeric,
    SmallInteger,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, enum_check, utcnow, uuid_pk

FEED_KEYS = ("nvd", "cisa_kev", "urlhaus", "malwarebazaar", "threatfox", "otx", "misp")
# One connector type serves many sources (``feed_sources.connector``): the built-in feeds are their own connector,
# Module 8 (Central Asia threat feed) adds generic connectors whose sources are rows in the regional registry.
REGIONAL_CONNECTOR_KEYS = ("rss", "html", "gdelt", "ransomwarelive", "telegram_web", "telegram_mtproto", "onion")
CONNECTOR_KEYS = FEED_KEYS + REGIONAL_CONNECTOR_KEYS
FEED_MODULES = ("intel", "regional")
SOURCE_KEY_PATTERN = r"^[a-z0-9][a-z0-9_]{0,47}$"
_SOURCE_KEY = re.compile(r"[a-z0-9][a-z0-9_]{0,47}")
TLP_LEVELS = ("clear", "green", "amber", "amber+strict", "red")
IOC_TYPES = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256")
IOC_STATUSES = ("active", "expired", "allowlisted", "false_positive")
RUN_STATUSES = ("running", "success", "partial", "failed")
ALLOWLIST_TYPES = ("ipv4", "ipv6", "cidr", "domain", "domain_suffix", "url", "url_prefix", "md5", "sha1", "sha256")
MATCH_TYPES = ("cpe", "vendor_product", "manual")
MATCH_STATUSES = ("open", "mitigated", "accepted_risk", "false_positive")

# Namespace for deterministic IOC ids: uuid5(NS, "<type>:<canonical value>")
IOC_NAMESPACE = uuid.UUID("6b1f2f4e-5a0c-4c55-9a1e-3e0d1b7c9f21")


def ioc_id(ioc_type: str, value: str) -> uuid.UUID:
    return uuid.uuid5(IOC_NAMESPACE, f"{ioc_type}:{value}")


def value_hash(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def is_valid_source_key(key: str) -> bool:
    """``feed_sources.key``: lowercase ASCII letters, digits and ``_``, 1-48 chars, not starting with ``_``."""
    return isinstance(key, str) and _SOURCE_KEY.fullmatch(key) is not None


def _connector_default(context: Any) -> Any:
    """ORM inserts without an explicit connector: the built-in feeds are their own connector."""
    return context.get_current_parameters().get("key")


class FeedSource(TimestampMixin, Base):
    __tablename__ = "feed_sources"

    id: Mapped[uuid.UUID] = uuid_pk()
    key: Mapped[str] = mapped_column(unique=True)
    name: Mapped[str]
    connector: Mapped[str] = mapped_column(default=_connector_default)
    module: Mapped[str] = mapped_column(default="intel", server_default=text("'intel'"))
    config: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    reliability: Mapped[str] = mapped_column(String(1), default="C", server_default=text("'C'"))
    default_confidence: Mapped[int] = mapped_column(SmallInteger, default=50, server_default=text("50"))
    interval_seconds: Mapped[int] = mapped_column(default=3600, server_default=text("3600"))
    integration_name: Mapped[str | None]
    requires_key: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    cursor: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    default_tlp: Mapped[str] = mapped_column(default="clear", server_default=text("'clear'"))
    lawful_basis: Mapped[str] = mapped_column(
        default="legitimate_interests", server_default=text("'legitimate_interests'")
    )
    purpose: Mapped[str] = mapped_column(
        default="Threat intelligence collection for network and information security (GDPR Recital 49)",
        server_default=text("'Threat intelligence collection for network and information security (GDPR Recital 49)'"),
    )
    lia_ref: Mapped[str | None]
    last_run_at: Mapped[dt.datetime | None]
    last_success_at: Mapped[dt.datetime | None]
    consecutive_failures: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    # "not before": set when a source asked us to back off (e.g. a Telegram FLOOD_WAIT longer than 60 s)
    next_run_at: Mapped[dt.datetime | None]

    __table_args__ = (
        CheckConstraint(f"key ~ '{SOURCE_KEY_PATTERN}'", name="key_format"),
        enum_check("connector", CONNECTOR_KEYS),
        enum_check("module", FEED_MODULES),
        enum_check("default_tlp", TLP_LEVELS),
        CheckConstraint("reliability IN ('A','B','C','D','E','F')", name="reliability_grade"),
        CheckConstraint("default_confidence BETWEEN 0 AND 100", name="confidence_range"),
        CheckConstraint("interval_seconds >= 60", name="interval_min"),
    )


class FeedRun(Base):
    __tablename__ = "feed_runs"

    id: Mapped[uuid.UUID] = uuid_pk()
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("feed_sources.id", ondelete="CASCADE"))
    processing_record_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("processing_records.id"))
    trigger: Mapped[str] = mapped_column(default="schedule", server_default=text("'schedule'"))
    triggered_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    started_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=text("now()"))
    finished_at: Mapped[dt.datetime | None]
    status: Mapped[str] = mapped_column(default="running", server_default=text("'running'"))
    fetched: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    created: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    updated: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    rejected: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    allowlisted: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    error: Mapped[str | None]
    # connector-reported counters (e.g. robots_disallowed, not_modified), summed over the run's batches
    stats: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))

    __table_args__ = (
        enum_check("trigger", ("schedule", "manual")),
        enum_check("status", RUN_STATUSES),
        Index("ix_feed_runs_source_started", "source_id", "started_at"),
    )


class Ioc(TimestampMixin, Base):
    __tablename__ = "iocs"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    type: Mapped[str]
    value: Mapped[str]
    value_sha256: Mapped[bytes] = mapped_column(LargeBinary)
    status: Mapped[str] = mapped_column(default="active", server_default=text("'active'"))
    confidence: Mapped[int] = mapped_column(SmallInteger, default=50, server_default=text("50"))
    base_confidence: Mapped[int] = mapped_column(SmallInteger, default=50, server_default=text("50"))
    first_seen: Mapped[dt.datetime]
    last_seen: Mapped[dt.datetime]
    expires_at: Mapped[dt.datetime]
    ttl_seconds: Mapped[int]
    tlp: Mapped[str] = mapped_column(default="clear", server_default=text("'clear'"))
    threat_types: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    malware_families: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    attack_techniques: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    tags: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    source_count: Mapped[int] = mapped_column(SmallInteger, default=1, server_default=text("1"))
    stix: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))

    __table_args__ = (
        UniqueConstraint("type", "value_sha256"),
        enum_check("type", IOC_TYPES),
        enum_check("status", IOC_STATUSES),
        enum_check("tlp", TLP_LEVELS),
        CheckConstraint("confidence BETWEEN 0 AND 100", name="confidence_range"),
        CheckConstraint("char_length(value) <= 2048", name="value_length"),
        Index("ix_iocs_tags", "tags", postgresql_using="gin"),
        Index("ix_iocs_attack_techniques", "attack_techniques", postgresql_using="gin"),
        Index("ix_iocs_status_expires", "status", "expires_at"),
        Index("ix_iocs_last_seen", "last_seen"),
        Index("ix_iocs_value_trgm", "value", postgresql_using="gin", postgresql_ops={"value": "gin_trgm_ops"}),
    )


class IocSighting(Base):
    __tablename__ = "ioc_sightings"

    ioc_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("iocs.id", ondelete="CASCADE"), primary_key=True)
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("feed_sources.id", ondelete="CASCADE"), primary_key=True)
    source_ref: Mapped[str | None]
    first_seen: Mapped[dt.datetime]
    last_seen: Mapped[dt.datetime]
    times_seen: Mapped[int] = mapped_column(default=1, server_default=text("1"))
    source_confidence: Mapped[int] = mapped_column(SmallInteger)
    context: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))


class AllowlistEntry(Base):
    __tablename__ = "allowlist_entries"

    id: Mapped[uuid.UUID] = uuid_pk()
    type: Mapped[str]
    value: Mapped[str]
    reason: Mapped[str]
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    expires_at: Mapped[dt.datetime | None]
    created_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=text("now()"))

    __table_args__ = (
        UniqueConstraint("type", "value"),
        enum_check("type", ALLOWLIST_TYPES),
        CheckConstraint("char_length(reason) >= 3", name="reason_required"),
    )


class Vulnerability(TimestampMixin, Base):
    __tablename__ = "vulnerabilities"

    cve_id: Mapped[str] = mapped_column(primary_key=True)
    published: Mapped[dt.datetime | None]
    last_modified: Mapped[dt.datetime | None]
    description: Mapped[str | None]
    cvss_version: Mapped[str | None]
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cvss_vector: Mapped[str | None]
    cvss_severity: Mapped[str | None]
    cwe_ids: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    cpe_criteria: Mapped[list[Any]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    reference_urls: Mapped[list[Any]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    kev: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    kev_date_added: Mapped[dt.date | None] = mapped_column(Date)
    kev_due_date: Mapped[dt.date | None] = mapped_column(Date)
    kev_ransomware: Mapped[str | None]
    kev_required_action: Mapped[str | None]
    kev_vendor: Mapped[str | None]
    kev_product: Mapped[str | None]
    kev_name: Mapped[str | None]
    stix: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))

    __table_args__ = (
        CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'", name="cve_id_format"),
        CheckConstraint("cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10", name="cvss_range"),
        Index("ix_vulnerabilities_kev_added", "kev", "kev_date_added"),
        Index("ix_vulnerabilities_last_modified", "last_modified"),
        Index("ix_vulnerabilities_cvss", "cvss_score"),
    )


class VulnerabilityMatch(TimestampMixin, Base):
    __tablename__ = "vulnerability_matches"

    id: Mapped[uuid.UUID] = uuid_pk()
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"))
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    match_type: Mapped[str]
    matched_on: Mapped[str | None]
    status: Mapped[str] = mapped_column(default="open", server_default=text("'open'"))
    first_matched_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=text("now()"))

    __table_args__ = (
        UniqueConstraint("cve_id", "asset_id"),
        enum_check("match_type", MATCH_TYPES),
        enum_check("status", MATCH_STATUSES),
    )


class AttackTechnique(TimestampMixin, Base):
    __tablename__ = "attack_techniques"

    id: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str]
    tactics: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    is_subtechnique: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    deprecated: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    url: Mapped[str | None]
    attack_version: Mapped[str | None]

    __table_args__ = (CheckConstraint("id ~ '^T[0-9]{4}(\\.[0-9]{3})?$'", name="technique_id_format"),)
