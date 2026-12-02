"""Pydantic schemas for Module 7 (docs/API.md "Module 7"). Shared by the API and realtime pushes."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

AlertStatus = Literal["new", "acknowledged", "in_progress", "resolved", "false_positive", "suppressed"]
Severity = Literal["info", "low", "medium", "high", "critical"]
AlertEventType = Literal[
    "ioc.created",
    "ioc.asset_match",
    "vuln.created",
    "vuln.kev_added",
    "vuln.asset_match",
    "exposure.detected",
    "feed.failed",
    "regional.asset_match",
]
TECHNIQUE_PATTERN = r"^T\d{4}(\.\d{3})?$"
TechniqueId = Annotated[str, Field(max_length=16)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# --------------------------------------------------------------------------- alerts


class RuleRef(BaseModel):
    id: uuid.UUID
    name: str


class AssetRef(BaseModel):
    id: uuid.UUID
    value: str
    criticality: int | None


class UserRef(BaseModel):
    id: uuid.UUID
    display_name: str | None


class AlertSummary(BaseModel):
    id: uuid.UUID
    title: str
    severity: str
    risk_score: int
    status: str
    event_type: str
    rule: RuleRef | None
    asset: AssetRef | None
    attack_techniques: list[str]
    tags: list[str]
    occurrences: int
    first_seen_at: dt.datetime
    last_seen_at: dt.datetime
    assignee: UserRef | None
    created_at: dt.datetime

    def realtime(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


class NotificationOut(BaseModel):
    channel_id: uuid.UUID
    channel_name: str
    channel_type: str
    status: str
    attempts: int
    sent_at: dt.datetime | None
    last_error: str | None


class TimelineEntry(BaseModel):
    ts: dt.datetime
    action: str
    actor_display: str | None
    outcome: str
    details: dict[str, Any]


class AlertDetail(AlertSummary):
    summary: str | None
    score_breakdown: dict[str, Any]
    cvss_score: float | None
    entity_type: str
    entity_id: str
    evidence: dict[str, Any]
    notifications: list[NotificationOut]
    timeline: list[TimelineEntry]


class TechniqueCount(BaseModel):
    id: str
    name: str | None
    count: int


class AlertStats(BaseModel):
    open_by_severity: dict[str, int]
    new_24h: int
    by_status: dict[str, int]
    top_techniques: list[TechniqueCount]


class TransitionIn(StrictModel):
    to: AlertStatus
    note: str | None = Field(default=None, max_length=2000)


class AssignIn(StrictModel):
    assignee_id: uuid.UUID | None


class AlertPatch(StrictModel):
    tags: list[Annotated[str, Field(max_length=100)]] | None = Field(default=None, max_length=50)
    attack_techniques: list[TechniqueId] | None = Field(default=None, max_length=50)


# --------------------------------------------------------------------------- rules


class RuleIn(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool = True
    event_type: AlertEventType
    conditions: dict[str, Any] = Field(default_factory=dict)
    severity_floor: Severity | None = None
    severity_override: Severity | None = None
    attack_techniques: list[TechniqueId] = Field(default_factory=list, max_length=50)
    channel_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    dedup_window_seconds: int = Field(default=86400, ge=0, le=2592000)


class RuleUpdate(RuleIn):
    version: int = Field(ge=1)


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: str | None
    enabled: bool
    event_type: str
    conditions: dict[str, Any]
    severity_floor: str | None
    severity_override: str | None
    attack_techniques: list[str]
    channel_ids: list[uuid.UUID]
    dedup_window_seconds: int
    version: int
    created_at: dt.datetime
    updated_at: dt.datetime


class RuleTestEvent(StrictModel):
    event_type: AlertEventType
    payload: dict[str, Any] = Field(default_factory=dict)
    asset_id: uuid.UUID | None = None


class RuleTestIn(StrictModel):
    rule: RuleIn
    event: RuleTestEvent


class RuleTestOut(BaseModel):
    matched: bool
    risk_score: int
    severity: str
    reasons: list[str]


# --------------------------------------------------------------------------- dashboard

FeedStatus = Literal["ok", "failing", "disabled", "missing_key", "never_run"]
TimeseriesMetric = Literal["alerts", "iocs", "exposures", "kev"]


class DashboardAlerts(BaseModel):
    open_by_severity: dict[str, int]
    new_24h: int


class DashboardIocs(BaseModel):
    active: int
    new_24h: int
    by_type: dict[str, int]


class DashboardVulns(BaseModel):
    kev_total: int
    kev_added_7d: int
    open_matches: int
    critical_open_matches: int


class DashboardExposures(BaseModel):
    open: int
    new_7d: int


class FeedHealth(BaseModel):
    key: str
    name: str
    status: FeedStatus
    last_success_at: dt.datetime | None


class DashboardSummary(BaseModel):
    alerts: DashboardAlerts
    iocs: DashboardIocs
    vulns: DashboardVulns
    exposures: DashboardExposures
    feeds: list[FeedHealth]
    generated_at: dt.datetime


class TimeseriesPoint(BaseModel):
    date: dt.date
    total: int
    breakdown: dict[str, int]


class Timeseries(BaseModel):
    metric: TimeseriesMetric
    days: int
    points: list[TimeseriesPoint]
