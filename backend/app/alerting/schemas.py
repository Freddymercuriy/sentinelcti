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
]
TECHNIQUE_PATTERN = r"^T\d{4}(\.\d{3})?$"
TechniqueId = Annotated[str, Field(max_length=16)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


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
