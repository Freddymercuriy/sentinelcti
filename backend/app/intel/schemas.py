"""Request/response schemas for the intel APIs (docs/API.md "Module 1")."""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Sequence
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints

from app.models import AllowlistEntry, Ioc
from app.models.intel import SOURCE_KEY_PATTERN
from app.schemas.foundation import StrictModel

IocType = Literal["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"]
IocStatus = Literal["active", "expired", "allowlisted", "false_positive"]
FeedKey = Annotated[str, StringConstraints(pattern=SOURCE_KEY_PATTERN)]  # feed_sources.key (any module)
AllowlistType = Literal["ipv4", "ipv6", "cidr", "domain", "domain_suffix", "url", "url_prefix", "md5", "sha1", "sha256"]
MAX_IOC_TAGS = 50


def _lower(value: Any) -> Any:
    return value.strip().lower() if isinstance(value, str) else value


Tag = Annotated[str, BeforeValidator(_lower), StringConstraints(pattern=r"^[a-z0-9:._-]{1,64}$")]


class IocSummary(BaseModel):
    id: uuid.UUID
    type: str
    value: str
    status: str
    confidence: int
    tlp: str
    first_seen: dt.datetime
    last_seen: dt.datetime
    expires_at: dt.datetime
    sources: list[str]
    source_count: int
    tags: list[str]
    threat_types: list[str]
    malware_families: list[str]
    attack_techniques: list[str]

    @classmethod
    def summary_fields(cls, ioc: Ioc, sources: Sequence[str] | None) -> dict[str, Any]:
        return {
            "id": ioc.id,
            "type": ioc.type,
            "value": ioc.value,
            "status": ioc.status,
            "confidence": ioc.confidence,
            "tlp": ioc.tlp,
            "first_seen": ioc.first_seen,
            "last_seen": ioc.last_seen,
            "expires_at": ioc.expires_at,
            "sources": list(sources or []),
            "source_count": ioc.source_count,
            "tags": list(ioc.tags),
            "threat_types": list(ioc.threat_types),
            "malware_families": list(ioc.malware_families),
            "attack_techniques": list(ioc.attack_techniques),
        }

    @classmethod
    def build(cls, ioc: Ioc, sources: Sequence[str] | None) -> IocSummary:
        return cls(**cls.summary_fields(ioc, sources))


class SightingOut(BaseModel):
    source: str
    source_name: str
    source_ref: str | None
    first_seen: dt.datetime
    last_seen: dt.datetime
    times_seen: int
    source_confidence: int
    context: dict[str, Any]


class IocDetail(IocSummary):
    base_confidence: int
    ttl_seconds: int
    attributes: dict[str, Any]
    stix: dict[str, Any]
    sightings: list[SightingOut]


class IocStats(BaseModel):
    active: int
    new_24h: int
    by_type: dict[str, int]
    by_source: dict[str, int]


class TagsUpdate(StrictModel):
    add: list[Tag] = Field(default_factory=list, max_length=MAX_IOC_TAGS)
    remove: list[Tag] = Field(default_factory=list, max_length=MAX_IOC_TAGS)


class StatusUpdate(StrictModel):
    status: Literal["false_positive", "active"]


class AllowlistCreate(StrictModel):
    type: AllowlistType
    value: str = Field(min_length=1, max_length=2048)
    reason: str = Field(min_length=3, max_length=500)
    expires_at: dt.datetime | None = None


class AllowlistOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    type: str
    value: str
    reason: str
    created_by: uuid.UUID | None
    expires_at: dt.datetime | None
    created_at: dt.datetime

    @classmethod
    def build(cls, entry: AllowlistEntry) -> AllowlistOut:
        return cls.model_validate(entry)
