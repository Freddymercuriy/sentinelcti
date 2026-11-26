"""Response/request models of the vulnerability and ATT&CK APIs (docs/API.md)."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from app.models import Vulnerability

SUMMARY_DESCRIPTION_LENGTH = 300
Severity = Literal["none", "low", "medium", "high", "critical"]
MatchStatus = Literal["open", "mitigated", "accepted_risk", "false_positive"]


def shorten(text: str | None, limit: int = SUMMARY_DESCRIPTION_LENGTH) -> str | None:
    if text is None or len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


class VulnSummary(BaseModel):
    cve_id: str
    description: str | None
    cvss_score: float | None
    cvss_severity: str | None
    cvss_version: str | None
    kev: bool
    kev_date_added: dt.date | None
    kev_due_date: dt.date | None
    kev_ransomware: str | None
    published: dt.datetime | None
    last_modified: dt.datetime | None
    open_matches: int

    @classmethod
    def fields_of(cls, row: Vulnerability, open_matches: int) -> dict[str, Any]:
        return {
            "cve_id": row.cve_id,
            "description": shorten(row.description),
            "cvss_score": float(row.cvss_score) if row.cvss_score is not None else None,
            "cvss_severity": row.cvss_severity,
            "cvss_version": row.cvss_version,
            "kev": bool(row.kev),
            "kev_date_added": row.kev_date_added,
            "kev_due_date": row.kev_due_date,
            "kev_ransomware": row.kev_ransomware,
            "published": row.published,
            "last_modified": row.last_modified,
            "open_matches": open_matches,
        }

    @classmethod
    def from_model(cls, row: Vulnerability, open_matches: int) -> VulnSummary:
        return cls(**cls.fields_of(row, open_matches))


class VulnStats(BaseModel):
    kev_total: int
    kev_added_7d: int
    open_matches: int
    critical_open_matches: int  # open matches whose platform risk severity (app.core.risk) is critical


class MatchOut(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    asset_value: str
    asset_type: str
    criticality: int
    match_type: str
    matched_on: str | None
    status: str
    first_matched_at: dt.datetime


class MatchUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: MatchStatus
