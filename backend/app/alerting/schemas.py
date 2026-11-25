"""Pydantic schemas for Module 7 (docs/API.md "Module 7"). Shared by the API and realtime pushes."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel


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
