"""Module 7 tables: rules, alerts, channels, notifications, report definitions and generated reports."""

from __future__ import annotations

import datetime as dt
import uuid
from decimal import Decimal
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Index, Numeric, SmallInteger, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, enum_check, utcnow, uuid_pk

ALERT_EVENT_TYPES = (
    "ioc.created",
    "ioc.asset_match",
    "vuln.created",
    "vuln.kev_added",
    "vuln.asset_match",
    "exposure.detected",
    "feed.failed",
    "regional.asset_match",
)
SEVERITIES = ("info", "low", "medium", "high", "critical")
ALERT_STATUSES = ("new", "acknowledged", "in_progress", "resolved", "false_positive", "suppressed")
OPEN_ALERT_STATUSES = ("new", "acknowledged", "in_progress")
CHANNEL_TYPES = ("slack", "email", "webhook", "syslog_cef", "splunk_hec", "telegram")
NOTIFICATION_STATUSES = ("pending", "sent", "retrying", "failed", "dead")
REPORT_TYPES = ("executive_summary", "alert_digest", "ioc_digest", "kev_exposure", "breach_exposure")
REPORT_FORMATS = ("pdf", "csv")
REPORT_STATUSES = ("pending", "done", "failed")


class AlertRule(TimestampMixin, Base):
    __tablename__ = "alert_rules"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(unique=True)
    description: Mapped[str | None]
    enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    event_type: Mapped[str]
    conditions: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    severity_floor: Mapped[str | None]
    severity_override: Mapped[str | None]
    attack_techniques: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    channel_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), default=list, server_default=text("'{}'")
    )
    dedup_window_seconds: Mapped[int] = mapped_column(default=86400, server_default=text("86400"))
    version: Mapped[int] = mapped_column(default=1, server_default=text("1"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    __table_args__ = (
        enum_check("event_type", ALERT_EVENT_TYPES),
        enum_check("severity_floor", SEVERITIES, nullable=True),
        enum_check("severity_override", SEVERITIES, nullable=True),
        CheckConstraint("dedup_window_seconds BETWEEN 0 AND 2592000", name="dedup_window_range"),
    )


class Alert(TimestampMixin, Base):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = uuid_pk()
    rule_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alert_rules.id", ondelete="SET NULL"))
    event_type: Mapped[str]
    title: Mapped[str]
    summary: Mapped[str | None]
    severity: Mapped[str]
    risk_score: Mapped[int] = mapped_column(SmallInteger)
    score_breakdown: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    asset_criticality: Mapped[int | None] = mapped_column(SmallInteger)
    entity_type: Mapped[str]
    entity_id: Mapped[str]
    fingerprint: Mapped[str]
    status: Mapped[str] = mapped_column(default="new", server_default=text("'new'"))
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    attack_techniques: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    tags: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    occurrences: Mapped[int] = mapped_column(default=1, server_default=text("1"))
    first_seen_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=text("now()"))
    last_seen_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=text("now()"))
    resolved_at: Mapped[dt.datetime | None]

    __table_args__ = (
        enum_check("event_type", ALERT_EVENT_TYPES),
        enum_check("severity", SEVERITIES),
        enum_check("status", ALERT_STATUSES),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_range"),
        CheckConstraint("char_length(title) <= 300", name="title_length"),
        Index(
            "uq_alerts_open_fingerprint",
            "fingerprint",
            unique=True,
            postgresql_where=text("status IN ('new','acknowledged','in_progress')"),
        ),
        Index("ix_alerts_status_severity_created", "status", "severity", "created_at"),
        Index("ix_alerts_attack_techniques", "attack_techniques", postgresql_using="gin"),
        Index("ix_alerts_entity", "entity_type", "entity_id"),
    )


class NotificationChannel(TimestampMixin, Base):
    __tablename__ = "notification_channels"

    id: Mapped[uuid.UUID] = uuid_pk()
    type: Mapped[str]
    name: Mapped[str] = mapped_column(unique=True)
    enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    min_severity: Mapped[str] = mapped_column(default="low", server_default=text("'low'"))
    config: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    secret_ciphertext: Mapped[str | None]
    secret_fingerprint: Mapped[str | None]
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    __table_args__ = (enum_check("type", CHANNEL_TYPES), enum_check("min_severity", SEVERITIES))


class Notification(TimestampMixin, Base):
    __tablename__ = "notifications"

    id: Mapped[uuid.UUID] = uuid_pk()
    alert_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"))
    channel_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("notification_channels.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(default="pending", server_default=text("'pending'"))
    attempts: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    next_attempt_at: Mapped[dt.datetime | None]
    last_error: Mapped[str | None]
    sent_at: Mapped[dt.datetime | None]

    __table_args__ = (UniqueConstraint("alert_id", "channel_id"), enum_check("status", NOTIFICATION_STATUSES))


class ReportDefinition(TimestampMixin, Base):
    __tablename__ = "report_definitions"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(unique=True)
    report_type: Mapped[str]
    format: Mapped[str]
    schedule_cron: Mapped[str | None]
    timezone: Mapped[str] = mapped_column(default="UTC", server_default=text("'UTC'"))
    filters: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    recipient_channel_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), default=list, server_default=text("'{}'")
    )
    enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    last_run_at: Mapped[dt.datetime | None]
    next_run_at: Mapped[dt.datetime | None]
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    __table_args__ = (enum_check("report_type", REPORT_TYPES), enum_check("format", REPORT_FORMATS))


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = uuid_pk()
    definition_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("report_definitions.id", ondelete="SET NULL"))
    report_type: Mapped[str]
    format: Mapped[str]
    status: Mapped[str] = mapped_column(default="pending", server_default=text("'pending'"))
    storage_key: Mapped[str | None]
    sha256: Mapped[str | None]
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    period_start: Mapped[dt.datetime | None]
    period_end: Mapped[dt.datetime | None]
    generated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    error: Mapped[str | None]
    created_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=text("now()"))
    expires_at: Mapped[dt.datetime]

    __table_args__ = (
        enum_check("report_type", REPORT_TYPES),
        enum_check("format", REPORT_FORMATS),
        enum_check("status", REPORT_STATUSES),
    )
