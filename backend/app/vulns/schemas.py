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


class VulnDetail(VulnSummary):
    cvss_vector: str | None
    cwe_ids: list[str]
    cpe_criteria: list[dict[str, Any]]
    reference_urls: list[str]
    kev_required_action: str | None
    kev_vendor: str | None
    kev_product: str | None
    kev_name: str | None
    matches: list[MatchOut]

    @classmethod
    def from_row(cls, row: Vulnerability, matches: list[MatchOut]) -> VulnDetail:
        return cls(
            **cls.fields_of(row, sum(1 for m in matches if m.status == "open"))
            | {
                "description": row.description,
                "cvss_vector": row.cvss_vector,
                "cwe_ids": list(row.cwe_ids or []),
                "cpe_criteria": list(row.cpe_criteria or []),
                "reference_urls": list(row.reference_urls or []),
                "kev_required_action": row.kev_required_action,
                "kev_vendor": row.kev_vendor,
                "kev_product": row.kev_product,
                "kev_name": row.kev_name,
                "matches": matches,
            }
        )


class MatchUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: MatchStatus


class TechniqueOut(BaseModel):
    id: str
    name: str
    tactics: list[str]
    is_subtechnique: bool
    url: str | None
