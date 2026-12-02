"""Foundation tables: users, assets, integrations, lawful-basis records, retention, audit log, outbox."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    FetchedValue,
    ForeignKey,
    Identity,
    Index,
    LargeBinary,
    SmallInteger,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, enum_check, utcnow, uuid_pk

ASSET_TYPES = ("domain", "hostname", "ipv4", "ipv6", "cidr", "application", "brand")
NETWORK_ASSET_TYPES = ("domain", "hostname", "ipv4", "ipv6", "cidr")
VERIFICATION_METHODS = ("dns_txt", "hibp_verified", "ipam_import", "registrar_record", "manual_approval")
ENVIRONMENTS = ("prod", "staging", "dev", "corp")
INTEGRATION_KINDS = (
    "nvd",
    "abusech",
    "otx",
    "misp",
    "hibp",
    "keycloak_admin",
    "entra",
    "okta",
    "reset_webhook",
    "twilio",
    "shodan",
    "censys",
    "ransomwarelive",
    "telegram_mtproto",
    "telegram_session",
)
LAWFUL_BASES = (
    "consent",
    "contract",
    "legal_obligation",
    "vital_interests",
    "public_task",
    "legitimate_interests",
)
CHECK_TYPES = (
    "feed_ingest",
    "hibp_domain_search",
    "manual_lookup",
    "asm_scan",
    "brand_scan",
    "leak_watch",
    "identity_risk_check",
    "report_generation",
    "regional_watch",
    "darkweb_watch",
    "media_analysis",
)
SUBJECT_TYPES = ("feed_source", "asset", "identifier_hmac", "report")
PROCESSING_OUTCOMES = ("running", "success", "partial", "failed")
DATA_CLASSES = (
    "iocs_expired",
    "feed_runs",
    "exposures_closed",
    "alerts_closed",
    "notifications",
    "reports",
    "processing_records",
    "audit_log",
    "event_outbox",
    "regional_items",
    "regional_tombstones",
    "regional_incidents",
    "llm_cache",
    "regional_publications",
    "regional_media_files",
    "regional_media_derived",
)
OUTBOX_STATUSES = ("pending", "done", "parked")


class User(TimestampMixin, Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = uuid_pk()
    issuer: Mapped[str]
    subject: Mapped[str]
    email: Mapped[str | None]
    display_name: Mapped[str | None]
    roles: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    is_active: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    last_login_at: Mapped[dt.datetime | None]

    __table_args__ = (UniqueConstraint("issuer", "subject"),)


class Asset(TimestampMixin, Base):
    """An organization-owned asset. Only verified assets may be monitored (DB-enforced)."""

    __tablename__ = "assets"

    id: Mapped[uuid.UUID] = uuid_pk()
    type: Mapped[str]
    value: Mapped[str]
    display_name: Mapped[str | None]
    owner_team: Mapped[str | None]
    criticality: Mapped[int] = mapped_column(SmallInteger, default=3, server_default=text("3"))
    environment: Mapped[str] = mapped_column(default="prod", server_default=text("'prod'"))
    internet_facing: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    tags: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    verified_at: Mapped[dt.datetime | None]
    verification_method: Mapped[str | None]
    verified_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    monitor_hibp: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    monitor_asm: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    monitor_brand: Mapped[bool] = mapped_column(default=False, server_default=text("false"))

    software: Mapped[list[AssetSoftware]] = relationship(
        back_populates="asset", cascade="all, delete-orphan", lazy="selectin"
    )

    __table_args__ = (
        UniqueConstraint("type", "value"),
        enum_check("type", ASSET_TYPES),
        enum_check("environment", ENVIRONMENTS),
        enum_check("verification_method", VERIFICATION_METHODS, nullable=True),
        CheckConstraint("criticality BETWEEN 1 AND 5", name="criticality_range"),
        CheckConstraint("(verified_at IS NULL) = (verification_method IS NULL)", name="verification_consistent"),
        CheckConstraint(
            "NOT monitor_hibp OR (type = 'domain' AND verified_at IS NOT NULL)", name="hibp_requires_verified_domain"
        ),
        CheckConstraint(
            "NOT monitor_asm OR (type IN ('domain','hostname','ipv4','ipv6','cidr') AND verified_at IS NOT NULL)",
            name="asm_requires_verified_network_asset",
        ),
        CheckConstraint(
            "NOT monitor_brand OR (type IN ('domain','brand') AND verified_at IS NOT NULL)",
            name="brand_requires_verified_asset",
        ),
    )


class AssetSoftware(TimestampMixin, Base):
    """Software running on an asset; vendor/product are lowercase CPE-style tokens."""

    __tablename__ = "asset_software"

    id: Mapped[uuid.UUID] = uuid_pk()
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    vendor: Mapped[str]
    product: Mapped[str]
    version: Mapped[str] = mapped_column(default="*", server_default=text("'*'"))
    cpe23: Mapped[str | None]

    asset: Mapped[Asset] = relationship(back_populates="software")

    __table_args__ = (
        UniqueConstraint("asset_id", "vendor", "product", "version"),
        Index("ix_asset_software_vendor_product", "vendor", "product"),
    )


class Integration(TimestampMixin, Base):
    """Credentials for an external service. ``secret_ciphertext`` is write-only via the API."""

    __tablename__ = "integrations"

    id: Mapped[uuid.UUID] = uuid_pk()
    kind: Mapped[str]
    name: Mapped[str] = mapped_column(unique=True)
    config: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    secret_ciphertext: Mapped[str | None]
    secret_fingerprint: Mapped[str | None]
    secret_updated_at: Mapped[dt.datetime | None]
    enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))

    __table_args__ = (
        enum_check("kind", INTEGRATION_KINDS),
        CheckConstraint("name ~ '^[a-z0-9][a-z0-9_-]{1,62}$'", name="name_format"),
    )


class ProcessingRecord(Base):
    """One row per check performed (GDPR Art. 5(2)/30 accountability). Basis rules are DB-enforced."""

    __tablename__ = "processing_records"

    id: Mapped[uuid.UUID] = uuid_pk()
    check_type: Mapped[str]
    subject_type: Mapped[str]
    subject_ref: Mapped[str]
    lawful_basis: Mapped[str]
    purpose: Mapped[str]
    lia_ref: Mapped[str | None]
    consent_ref: Mapped[str | None]
    performed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    performed_by_system: Mapped[str | None]
    started_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())
    finished_at: Mapped[dt.datetime | None]
    outcome: Mapped[str] = mapped_column(default="running", server_default=text("'running'"))
    result_summary: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    retention_until: Mapped[dt.datetime]
    created_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())

    __table_args__ = (
        enum_check("check_type", CHECK_TYPES),
        enum_check("subject_type", SUBJECT_TYPES),
        enum_check("lawful_basis", LAWFUL_BASES),
        enum_check("outcome", PROCESSING_OUTCOMES),
        CheckConstraint("char_length(purpose) >= 10", name="purpose_length"),
        CheckConstraint("lawful_basis <> 'legitimate_interests' OR lia_ref IS NOT NULL", name="lia_required"),
        CheckConstraint("lawful_basis <> 'consent' OR consent_ref IS NOT NULL", name="consent_ref_required"),
        CheckConstraint("performed_by IS NOT NULL OR performed_by_system IS NOT NULL", name="performer_required"),
        Index("ix_processing_records_type_started", "check_type", "started_at"),
    )


class RetentionPolicy(Base):
    __tablename__ = "retention_policies"

    data_class: Mapped[str] = mapped_column(primary_key=True)
    retention_days: Mapped[int]
    action: Mapped[str] = mapped_column(default="delete", server_default=text("'delete'"))
    legal_hold: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now(), onupdate=utcnow)

    __table_args__ = (
        enum_check("data_class", DATA_CLASSES),
        enum_check("action", ("delete", "anonymize")),
        CheckConstraint("retention_days BETWEEN 1 AND 3650", name="retention_range"),
    )


class AuditLog(Base):
    """Append-only, hash-chained. ``id``/``ts``/``prev_hash``/``hash`` are assigned by a DB trigger."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False, server_default=FetchedValue())
    ts: Mapped[dt.datetime] = mapped_column(server_default=func.clock_timestamp())
    actor_type: Mapped[str]
    actor_id: Mapped[str | None]
    actor_display: Mapped[str | None]
    action: Mapped[str]
    target_type: Mapped[str | None]
    target_id: Mapped[str | None]
    outcome: Mapped[str] = mapped_column(default="success", server_default=text("'success'"))
    ip: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str | None]
    request_id: Mapped[str | None]
    details: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    prev_hash: Mapped[bytes] = mapped_column(LargeBinary, server_default=FetchedValue())
    hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True, server_default=FetchedValue())

    __table_args__ = (
        enum_check("actor_type", ("user", "service", "system")),
        enum_check("outcome", ("success", "denied", "error")),
        Index("ix_audit_log_ts", "ts"),
        Index("ix_audit_log_target", "target_type", "target_id"),
        Index("ix_audit_log_actor_ts", "actor_id", "ts"),
        Index("ix_audit_log_action", "action"),
    )


class AuditChainHead(Base):
    """Single row tracking the last audit entry; updated only by the SECURITY DEFINER chain trigger."""

    __tablename__ = "audit_chain_head"

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    last_id: Mapped[int] = mapped_column(BigInteger)
    last_hash: Mapped[bytes] = mapped_column(LargeBinary)

    __table_args__ = (CheckConstraint("id = 1", name="single_row"),)


class EventOutbox(Base):
    """Transactional outbox: domain events written with the data change, dispatched asynchronously."""

    __tablename__ = "event_outbox"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    event_type: Mapped[str]
    entity_type: Mapped[str]
    entity_id: Mapped[str]
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    status: Mapped[str] = mapped_column(default="pending", server_default=text("'pending'"))
    attempts: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    last_error: Mapped[str | None]
    available_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())
    created_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=func.now())
    processed_at: Mapped[dt.datetime | None]

    __table_args__ = (
        enum_check("status", OUTBOX_STATUSES),
        Index("ix_event_outbox_pending", "available_at", "id", postgresql_where=text("status = 'pending'")),
        Index("ix_event_outbox_entity", "entity_type", "entity_id"),
    )
