"""Module 2 tables: HIBP breach catalog and per-employee exposures (PII encrypted + blind index)."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    ForeignKey,
    Index,
    LargeBinary,
    SmallInteger,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, enum_check, utcnow, uuid_pk

EXPOSURE_STATUSES = (
    "new",
    "triaged",
    "reset_requested",
    "reset_completed",
    "closed",
    "false_positive",
    "accepted_risk",
)
SEVERITIES = ("info", "low", "medium", "high", "critical")


class Breach(TimestampMixin, Base):
    __tablename__ = "breaches"

    name: Mapped[str] = mapped_column(primary_key=True)
    title: Mapped[str]
    domain: Mapped[str | None]
    breach_date: Mapped[dt.date | None] = mapped_column(Date)
    added_date: Mapped[dt.datetime | None]
    modified_date: Mapped[dt.datetime | None]
    pwn_count: Mapped[int] = mapped_column(BigInteger, default=0, server_default=text("0"))
    data_classes: Mapped[list[str]] = mapped_column(default=list, server_default=text("'{}'"))
    is_verified: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    is_fabricated: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    is_sensitive: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    is_retired: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    is_spam_list: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    is_malware: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    is_stealer_log: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    description_sanitized: Mapped[str | None]


class Exposure(TimestampMixin, Base):
    __tablename__ = "exposures"

    id: Mapped[uuid.UUID] = uuid_pk()
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="RESTRICT"))
    breach_name: Mapped[str] = mapped_column(ForeignKey("breaches.name", ondelete="RESTRICT"))
    email_hmac: Mapped[bytes] = mapped_column(LargeBinary)
    email_ciphertext: Mapped[str]
    email_masked: Mapped[str]
    sensitive: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    severity: Mapped[str] = mapped_column(default="medium", server_default=text("'medium'"))
    risk_score: Mapped[int] = mapped_column(SmallInteger, default=0, server_default=text("0"))
    score_breakdown: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    status: Mapped[str] = mapped_column(default="new", server_default=text("'new'"))
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reset_provider: Mapped[str | None]
    reset_ref: Mapped[str | None]
    reset_requested_at: Mapped[dt.datetime | None]
    reset_completed_at: Mapped[dt.datetime | None]
    accepted_until: Mapped[dt.datetime | None]
    detected_by_record_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("processing_records.id"))
    first_detected_at: Mapped[dt.datetime] = mapped_column(default=utcnow, server_default=text("now()"))
    closed_at: Mapped[dt.datetime | None]

    __table_args__ = (
        UniqueConstraint("email_hmac", "breach_name"),
        enum_check("status", EXPOSURE_STATUSES),
        enum_check("severity", SEVERITIES),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_range"),
        CheckConstraint("status <> 'accepted_risk' OR accepted_until IS NOT NULL", name="accepted_until_required"),
        Index("ix_exposures_status", "status"),
        Index("ix_exposures_asset", "asset_id"),
    )
