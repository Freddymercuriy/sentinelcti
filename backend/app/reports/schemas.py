"""Request/response models for /report-definitions and /reports (docs/API.md "Reports")."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models import Report, ReportDefinition
from app.reports import schedule

ReportType = Literal["executive_summary", "alert_digest", "ioc_digest", "kev_exposure", "breach_exposure"]
ReportFormat = Literal["pdf", "csv"]
Severity = Literal["info", "low", "medium", "high", "critical"]
MAX_PERIOD = dt.timedelta(days=366)


def _utc(value: dt.datetime | None) -> dt.datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value.astimezone(dt.UTC)


class ReportFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attach: bool = False
    min_severity: Severity | None = None
    period_days: int | None = Field(default=None, ge=1, le=366)


class ReportDefinitionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    report_type: ReportType
    format: ReportFormat
    schedule_cron: str | None = Field(default=None, max_length=100)
    timezone: str = Field(default="UTC", max_length=64)
    filters: ReportFilters = Field(default_factory=ReportFilters)
    recipient_channel_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("schedule_cron")
    @classmethod
    def _cron(cls, value: str | None) -> str | None:
        return schedule.validate_cron(value) if value else None

    @field_validator("timezone")
    @classmethod
    def _timezone(cls, value: str) -> str:
        return schedule.validate_timezone(value)

    @field_validator("recipient_channel_ids")
    @classmethod
    def _unique(cls, value: list[uuid.UUID]) -> list[uuid.UUID]:
        return list(dict.fromkeys(value))


class ReportDefinitionOut(BaseModel):
    id: uuid.UUID
    name: str
    report_type: str
    format: str
    schedule_cron: str | None
    timezone: str
    filters: dict[str, Any]
    recipient_channel_ids: list[uuid.UUID]
    enabled: bool
    last_run_at: dt.datetime | None
    next_run_at: dt.datetime | None
    created_by: uuid.UUID | None
    created_at: dt.datetime
    updated_at: dt.datetime

    @classmethod
    def from_model(cls, d: ReportDefinition) -> ReportDefinitionOut:
        return cls(
            id=d.id,
            name=d.name,
            report_type=d.report_type,
            format=d.format,
            schedule_cron=d.schedule_cron,
            timezone=d.timezone,
            filters=dict(d.filters or {}),
            recipient_channel_ids=list(d.recipient_channel_ids or []),
            enabled=d.enabled,
            last_run_at=d.last_run_at,
            next_run_at=d.next_run_at,
            created_by=d.created_by,
            created_at=d.created_at,
            updated_at=d.updated_at,
        )


class GenerateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_type: ReportType
    format: ReportFormat
    period_start: dt.datetime | None = None
    period_end: dt.datetime | None = None

    @model_validator(mode="after")
    def _period(self) -> GenerateIn:
        self.period_start, self.period_end = _utc(self.period_start), _utc(self.period_end)
        if self.period_start and self.period_end:
            if self.period_start >= self.period_end:
                raise ValueError("period_start must be before period_end")
            if self.period_end - self.period_start > MAX_PERIOD:
                raise ValueError("the period must not exceed 366 days")
        return self


class GenerateOut(BaseModel):
    report_id: uuid.UUID


class ReportOut(BaseModel):
    id: uuid.UUID
    definition_id: uuid.UUID | None
    report_type: str
    format: str
    status: str
    size_bytes: int | None
    sha256: str | None
    period_start: dt.datetime | None
    period_end: dt.datetime | None
    created_at: dt.datetime
    expires_at: dt.datetime
    error: str | None

    @classmethod
    def from_model(cls, r: Report) -> ReportOut:
        return cls(
            id=r.id,
            definition_id=r.definition_id,
            report_type=r.report_type,
            format=r.format,
            status=r.status,
            size_bytes=r.size_bytes,
            sha256=r.sha256,
            period_start=r.period_start,
            period_end=r.period_end,
            created_at=r.created_at,
            expires_at=r.expires_at,
            error=r.error,
        )
