"""Request/response models for /channels (docs/API.md "Channels")."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import NotificationChannel

ChannelType = Literal["slack", "email", "webhook", "syslog_cef", "splunk_hec", "telegram"]
Severity = Literal["info", "low", "medium", "high", "critical"]


class ChannelIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: ChannelType
    name: str = Field(min_length=1, max_length=100)
    enabled: bool = True
    min_severity: Severity = "low"
    config: dict[str, Any] = Field(default_factory=dict)
    secret: str | None = Field(default=None, min_length=1, max_length=2048, description="Write-only")

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("name must not be blank")
        return value


class ChannelUpdate(ChannelIn):
    """PUT body: like POST; an omitted ``secret`` keeps the stored one, an omitted ``type`` keeps the type."""

    type: ChannelType | None = None  # type: ignore[assignment]


class ChannelOut(BaseModel):
    id: uuid.UUID
    type: str
    name: str
    enabled: bool
    min_severity: str
    config: dict[str, Any]
    has_secret: bool
    secret_fingerprint: str | None
    created_at: dt.datetime
    updated_at: dt.datetime

    @classmethod
    def from_model(cls, channel: NotificationChannel) -> ChannelOut:
        return cls(
            id=channel.id,
            type=channel.type,
            name=channel.name,
            enabled=channel.enabled,
            min_severity=channel.min_severity,
            config=dict(channel.config or {}),
            has_secret=bool(channel.secret_ciphertext),
            secret_fingerprint=channel.secret_fingerprint if channel.secret_ciphertext else None,
            created_at=channel.created_at,
            updated_at=channel.updated_at,
        )


class ChannelTestResult(BaseModel):
    ok: bool
    error: str | None = None
