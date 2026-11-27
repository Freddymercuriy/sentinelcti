"""Module 2 API shapes (docs/API.md "Module 2")."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.privacy import ProcessingBasis
from app.exposure.catalog import sanitize_description
from app.models import Breach

ExposureStatus = Literal[
    "new", "triaged", "reset_requested", "reset_completed", "closed", "false_positive", "accepted_risk"
]
Severity = Literal["info", "low", "medium", "high", "critical"]
ResetProviderName = Literal["keycloak", "webhook", "manual"]
Note = Field(default=None, max_length=1000)

RESTRICTED_NAME = "restricted"
RESTRICTED_TITLE = "Sensitive breach (restricted)"


class BreachOut(BaseModel):
    name: str
    title: str
    domain: str | None
    breach_date: dt.date | None
    added_date: dt.datetime | None
    pwn_count: int
    data_classes: list[str]
    is_verified: bool
    is_sensitive: bool
    is_stealer_log: bool
    description: str | None

    @classmethod
    def from_model(cls, breach: Breach) -> BreachOut:
        """Catalogue row -> API shape; the stored description is sanitized again on the way out."""
        return cls(
            name=breach.name,
            title=breach.title,
            domain=breach.domain,
            breach_date=breach.breach_date,
            added_date=breach.added_date,
            pwn_count=breach.pwn_count,
            data_classes=list(breach.data_classes),
            is_verified=breach.is_verified,
            is_sensitive=breach.is_sensitive,
            is_stealer_log=breach.is_stealer_log,
            description=sanitize_description(breach.description_sanitized),
        )

    @classmethod
    def restricted(cls) -> BreachOut:
        """Placeholder for callers without ``exposures:read_sensitive``."""
        return cls(
            name=RESTRICTED_NAME,
            title=RESTRICTED_TITLE,
            domain=None,
            breach_date=None,
            added_date=None,
            pwn_count=0,
            data_classes=[],
            is_verified=False,
            is_sensitive=True,
            is_stealer_log=False,
            description=None,
        )


class AssetRef(BaseModel):
    id: uuid.UUID
    value: str


class ExposureOut(BaseModel):
    id: uuid.UUID
    email: str
    email_masked: str
    asset: AssetRef
    breach: BreachOut
    status: str
    severity: str
    risk_score: int
    first_detected_at: dt.datetime
    assignee_id: uuid.UUID | None
    reset_provider: str | None
    reset_ref: str | None
    reset_requested_at: dt.datetime | None
    reset_completed_at: dt.datetime | None
    accepted_until: dt.datetime | None
    closed_at: dt.datetime | None


class TimelineEntry(BaseModel):
    ts: dt.datetime
    action: str
    actor_display: str | None
    outcome: str
    details: dict[str, Any]


class ExposureDetail(ExposureOut):
    score_breakdown: dict[str, Any]
    timeline: list[TimelineEntry]


class TopBreach(BaseModel):
    name: str
    title: str
    count: int


class ExposureStats(BaseModel):
    open: int
    new_7d: int
    by_status: dict[str, int]
    by_severity: dict[str, int]
    top_breaches: list[TopBreach]


class MonitoredDomain(BaseModel):
    asset_id: uuid.UUID
    domain: str
    verified: bool
    monitor_hibp: bool
    last_checked_at: dt.datetime | None
    last_outcome: str | None
    open_exposures: int


class CheckRequest(ProcessingBasis):
    """``POST /exposures/check``: the asset plus the lawful basis for this manual check."""

    asset_id: uuid.UUID


class CheckQueued(BaseModel):
    queued: bool = True
    processing_record_id: uuid.UUID


class TransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    to: ExposureStatus
    note: str | None = Note
    accepted_until: dt.datetime | None = None


class ResetBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: ResetProviderName
    note: str | None = Note


class CompleteResetBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str | None = Note


class BulkResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ids: list[uuid.UUID] = Field(min_length=1, max_length=100)
    provider: ResetProviderName
    reason: str = Field(min_length=3, max_length=1000)

    @field_validator("ids")
    @classmethod
    def _unique(cls, ids: list[uuid.UUID]) -> list[uuid.UUID]:
        if len(set(ids)) != len(ids):
            raise ValueError("ids must be unique")
        return ids


class BulkResetFailure(BaseModel):
    id: uuid.UUID
    error: str


class BulkResetResult(BaseModel):
    requested: list[uuid.UUID]
    failed: list[BulkResetFailure]
