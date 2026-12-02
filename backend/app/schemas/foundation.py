"""Pydantic v2 request/response schemas for foundation APIs."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import Asset, AssetSoftware, Integration

AssetType = Literal["domain", "hostname", "ipv4", "ipv6", "cidr", "application", "brand"]
Environment = Literal["prod", "staging", "dev", "corp"]
VerificationMethod = Literal["dns_txt", "hibp_verified", "ipam_import", "registrar_record", "manual_approval"]
IntegrationKind = Literal[
    "nvd",
    "abusech",
    "otx",
    "misp",
    "hibp",
    "keycloak_admin",
    "entra",
    "okta",
    "reset_webhook",
    "twilio",
    "shodan",
    "censys",
    "ransomwarelive",
]
Tag = Annotated[str, Field(min_length=1, max_length=50, pattern=r"^[A-Za-z0-9][A-Za-z0-9 _.:/-]*$")]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------------------------------------------------------------- assets


class SoftwareIn(StrictModel):
    vendor: str = Field(min_length=1, max_length=100)
    product: str = Field(min_length=1, max_length=100)
    version: str = Field(default="*", min_length=1, max_length=64)
    cpe23: str | None = Field(default=None, max_length=255, pattern=r"^cpe:2\.3:[aho*-]:")


class SoftwareOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    vendor: str
    product: str
    version: str
    cpe23: str | None


class AssetCreate(StrictModel):
    type: AssetType
    value: str = Field(min_length=1, max_length=300)
    display_name: str | None = Field(default=None, max_length=200)
    owner_team: str | None = Field(default=None, max_length=100)
    criticality: int = Field(default=3, ge=1, le=5)
    environment: Environment = "prod"
    internet_facing: bool = False
    tags: list[Tag] = Field(default_factory=list, max_length=20)
    monitor_hibp: bool = False
    monitor_asm: bool = False
    monitor_brand: bool = False


class AssetUpdate(StrictModel):
    display_name: str | None = Field(default=None, max_length=200)
    owner_team: str | None = Field(default=None, max_length=100)
    criticality: int | None = Field(default=None, ge=1, le=5)
    environment: Environment | None = None
    internet_facing: bool | None = None
    tags: list[Tag] | None = Field(default=None, max_length=20)
    monitor_hibp: bool | None = None
    monitor_asm: bool | None = None
    monitor_brand: bool | None = None


class VerifyRequest(StrictModel):
    method: VerificationMethod
    evidence: str | None = Field(default=None, max_length=500)


class AssetOut(BaseModel):
    id: uuid.UUID
    type: str
    value: str
    display_name: str | None
    owner_team: str | None
    criticality: int
    environment: str
    internet_facing: bool
    tags: list[str]
    verified: bool
    verified_at: dt.datetime | None
    verification_method: str | None
    monitor_hibp: bool
    monitor_asm: bool
    monitor_brand: bool
    software: list[SoftwareOut]
    created_at: dt.datetime
    updated_at: dt.datetime

    @classmethod
    def from_model(cls, asset: Asset, software: list[AssetSoftware] | None = None) -> AssetOut:
        return cls(
            id=asset.id,
            type=asset.type,
            value=asset.value,
            display_name=asset.display_name,
            owner_team=asset.owner_team,
            criticality=asset.criticality,
            environment=asset.environment,
            internet_facing=asset.internet_facing,
            tags=list(asset.tags or []),
            verified=asset.verified_at is not None,
            verified_at=asset.verified_at,
            verification_method=asset.verification_method,
            monitor_hibp=asset.monitor_hibp,
            monitor_asm=asset.monitor_asm,
            monitor_brand=asset.monitor_brand,
            software=[SoftwareOut.model_validate(s) for s in (software if software is not None else asset.software)],
            created_at=asset.created_at,
            updated_at=asset.updated_at,
        )


# ---------------------------------------------------------------- integrations


class IntegrationUpsert(StrictModel):
    kind: IntegrationKind
    config: dict[str, Any] | None = None
    secret: str | None = Field(default=None, min_length=1, max_length=4096)
    clear_secret: bool = False
    enabled: bool | None = None

    @field_validator("config")
    @classmethod
    def _config(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        from app.core.integrations import validate_config

        return None if v is None else validate_config(v)


class IntegrationOut(BaseModel):
    id: uuid.UUID
    kind: str
    name: str
    config: dict[str, Any]
    enabled: bool
    has_secret: bool
    secret_fingerprint: str | None
    secret_updated_at: dt.datetime | None
    created_at: dt.datetime
    updated_at: dt.datetime

    @classmethod
    def from_model(cls, i: Integration) -> IntegrationOut:
        return cls(
            id=i.id,
            kind=i.kind,
            name=i.name,
            config=i.config or {},
            enabled=i.enabled,
            has_secret=bool(i.secret_ciphertext),
            secret_fingerprint=i.secret_fingerprint,
            secret_updated_at=i.secret_updated_at,
            created_at=i.created_at,
            updated_at=i.updated_at,
        )


# ---------------------------------------------------------------- governance


class AuditEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: dt.datetime
    actor_type: str
    actor_id: str | None
    actor_display: str | None
    action: str
    target_type: str | None
    target_id: str | None
    outcome: str
    ip: str | None
    user_agent: str | None
    request_id: str | None
    details: dict[str, Any]
    hash: str
    prev_hash: str

    @field_validator("ip", mode="before")
    @classmethod
    def _ip(cls, v: Any) -> str | None:
        return None if v is None else str(v)

    @field_validator("hash", "prev_hash", mode="before")
    @classmethod
    def _hex(cls, v: Any) -> str:
        return bytes(v).hex() if isinstance(v, (bytes, bytearray, memoryview)) else str(v)


class VerifyOut(BaseModel):
    ok: bool
    checked: int
    first_broken_id: int | None
    head_id: int
    head_hash: str
    reason: str | None


class ProcessingRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    check_type: str
    subject_type: str
    subject_ref: str
    lawful_basis: str
    purpose: str
    lia_ref: str | None
    consent_ref: str | None
    performed_by: uuid.UUID | None
    performed_by_system: str | None
    started_at: dt.datetime
    finished_at: dt.datetime | None
    outcome: str
    result_summary: dict[str, Any]
    retention_until: dt.datetime


class RetentionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    data_class: str
    retention_days: int
    action: str
    legal_hold: bool
    updated_at: dt.datetime
    updated_by: uuid.UUID | None


class RetentionUpdate(StrictModel):
    retention_days: int = Field(ge=1, le=3650)
    legal_hold: bool | None = None
    action: Literal["delete", "anonymize"] | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    display_name: str | None
    email: str | None
    roles: list[str]
    last_login_at: dt.datetime | None
