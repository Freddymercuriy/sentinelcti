"""Domain event payloads for vulnerabilities (docs/API.md, "Domain events").

``vendors``/``products`` are lowercase canonical CPE tokens taken from the *vulnerable* CPE criteria and the
KEV vendor/product names, so alert rules can match on ``paloaltonetworks``/``pan-os`` whatever the source.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.core.canonical import InvalidValue, canonical_cpe_token
from app.models import Vulnerability
from app.vulns.cpe import parse_cpe23


def cpe_token(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return canonical_cpe_token(value)
    except InvalidValue:
        return None


def vendor_product_tokens(row: Vulnerability) -> tuple[list[str], list[str]]:
    vendors: set[str] = set()
    products: set[str] = set()
    for entry in row.cpe_criteria or ():
        if not isinstance(entry, dict) or not entry.get("vulnerable"):
            continue
        cpe = parse_cpe23(entry.get("criteria"))
        if cpe is None:
            continue
        if vendor := cpe_token(cpe.vendor):
            vendors.add(vendor)
        if product := cpe_token(cpe.product):
            products.add(product)
    if vendor := cpe_token(row.kev_vendor):
        vendors.add(vendor)
    if product := cpe_token(row.kev_product):
        products.add(product)
    return sorted(vendors), sorted(products)


def vuln_payload(row: Vulnerability) -> dict[str, Any]:
    """``vuln.created``: ``{cve_id, cvss_score, cvss_severity, kev, kev_ransomware, cwe_ids, vendors, products}``."""
    vendors, products = vendor_product_tokens(row)
    return {
        "cve_id": row.cve_id,
        "cvss_score": float(row.cvss_score) if row.cvss_score is not None else None,
        "cvss_severity": row.cvss_severity,
        "kev": bool(row.kev),
        "kev_ransomware": row.kev_ransomware,
        "cwe_ids": list(row.cwe_ids or []),
        "vendors": vendors,
        "products": products,
    }


def kev_payload(row: Vulnerability) -> dict[str, Any]:
    """``vuln.kev_added``: the ``vuln.created`` fields + ``{kev_date_added, kev_due_date, kev_name}``."""
    return vuln_payload(row) | {
        "kev_date_added": row.kev_date_added.isoformat() if row.kev_date_added else None,
        "kev_due_date": row.kev_due_date.isoformat() if row.kev_due_date else None,
        "kev_name": row.kev_name,
    }


def match_payload(row: Vulnerability, asset_id: uuid.UUID, match_type: str) -> dict[str, Any]:
    """``vuln.asset_match``: the ``vuln.created`` fields + ``{asset_id, match_type}``."""
    return vuln_payload(row) | {"asset_id": str(asset_id), "match_type": match_type}
