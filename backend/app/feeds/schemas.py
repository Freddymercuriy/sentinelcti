"""Pydantic schemas for the ``/feeds`` API (docs/API.md, "Feeds")."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.feeds.status import FeedStatus

Reliability = Literal["A", "B", "C", "D", "E", "F"]
Tlp = Literal["clear", "green", "amber", "amber+strict", "red"]
MAX_INTERVAL_SECONDS = 7 * 86400


class FeedRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    trigger: str
    status: str
    started_at: dt.datetime
    finished_at: dt.datetime | None
    fetched: int
    created: int
    updated: int
    rejected: int
    allowlisted: int
    error: str | None
    stats: dict[str, int] = Field(default_factory=dict)


class FeedOut(BaseModel):
    key: str
    name: str
    enabled: bool
    reliability: str
    default_confidence: int
    interval_seconds: int
    requires_key: bool
    has_key: bool
    default_tlp: str
    last_run_at: dt.datetime | None
    last_success_at: dt.datetime | None
    consecutive_failures: int
    status: FeedStatus
    last_run: FeedRunOut | None


class FeedUpdate(BaseModel):
    """Partial update; ``null`` means "leave unchanged"."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    interval_seconds: int | None = Field(default=None, ge=60, le=MAX_INTERVAL_SECONDS)
    reliability: Reliability | None = None
    default_confidence: int | None = Field(default=None, ge=0, le=100)
    default_tlp: Tlp | None = None


class QueuedOut(BaseModel):
    queued: bool
