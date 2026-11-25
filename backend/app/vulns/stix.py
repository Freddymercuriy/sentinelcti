"""STIX 2.1 Vulnerability SDO for each CVE (stored in ``vulnerabilities.stix``).

The id is deterministic (``uuid5`` over the CVE id in the STIX 2.1 deterministic-id namespace), so every
export of the same CVE carries the same id. ``created`` is kept from the first stored version; ``modified``
moves to the ingest time whenever the row changes.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from app.models import Vulnerability

STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve_id}"


def stix_id(cve_id: str) -> str:
    return f"vulnerability--{uuid.uuid5(STIX_NAMESPACE, cve_id)}"


def stix_timestamp(value: dt.datetime) -> str:
    utc = value.astimezone(dt.UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def _parse_timestamp(value: Any) -> dt.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def stix_vulnerability(
    row: Vulnerability, *, now: dt.datetime, previous: dict[str, Any] | None = None
) -> dict[str, Any]:
    created = _parse_timestamp((previous or {}).get("created")) or row.published or now
    obj: dict[str, Any] = {
        "type": "vulnerability",
        "spec_version": "2.1",
        "id": stix_id(row.cve_id),
        "created": stix_timestamp(created),
        "modified": stix_timestamp(max(now, created)),
        "name": row.cve_id,
    }
    if row.description:
        obj["description"] = row.description
    obj["external_references"] = [
        {"source_name": "cve", "external_id": row.cve_id},
        {"source_name": "nvd", "url": NVD_DETAIL_URL.format(cve_id=row.cve_id)},
    ]
    return obj
