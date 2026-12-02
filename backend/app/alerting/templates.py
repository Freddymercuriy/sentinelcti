"""Alert text, evidence and identity, derived purely from the event payload.

* ``entity_key`` / ``fingerprint``: dedup identity, ``sha256(f"{rule_id}|{entity key}")`` with entity keys
  ``vuln:{cve}:asset:{asset_id}``, ``ioc:{ioc_id}:asset:{asset_id}``, ``exposure:{exposure_id}``,
  ``vuln:{cve}``, ``ioc:{ioc_id}`` (ioc.created), ``feed:{source_key}`` and
  ``regional:{incident_id}:asset:{asset_id}``.
* ``render``: title (<= 300 chars) and summary per event type. Exposure texts never contain the email, and a
  sensitive breach is never named (its name is restricted to ``exposures:read_sensitive``).
* ``evidence``: a minimal payload subset. Exposure alerts carry only the exposure id and the masked email.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping
from typing import Any

from app.alerting.scoring import cvss_of, ransomware_known, strings
from app.core.crypto import mask_email

TITLE_MAX = 300
SUMMARY_MAX = 2000
VALUE_IN_TITLE_MAX = 120
VALUE_MAX = 2048
ERROR_MAX = 500
LIST_MAX = 20

VULN_KEYS = ("cve_id", "cvss_score", "cvss_severity", "kev", "kev_ransomware", "cwe_ids", "vendors", "products")
KEV_KEYS = ("kev_date_added", "kev_due_date", "kev_name")
IOC_KEYS = ("ioc_id", "type", "value", "confidence", "sources", "threat_types", "malware_families", "tlp")
FEED_KEYS = ("source_key", "run_id", "consecutive_failures", "error")
REGIONAL_KEYS = (
    "incident_id",
    "item_id",
    "asset_id",
    "matched",
    "category",
    "severity",
    "countries",
    "is_claim",
    "confidence",
    "source_key",
)
EVIDENCE_KEYS: dict[str, tuple[str, ...]] = {
    "vuln.created": VULN_KEYS,
    "vuln.kev_added": VULN_KEYS + KEV_KEYS,
    "vuln.asset_match": (*VULN_KEYS, "asset_id", "match_type"),
    "ioc.created": IOC_KEYS,
    "ioc.asset_match": (*IOC_KEYS, "asset_id"),
    "feed.failed": FEED_KEYS,
    "regional.asset_match": REGIONAL_KEYS,
}


def _text(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list, tuple)):
        return None
    text = str(value).strip()
    return text or None


def _uuid_text(value: Any) -> str | None:
    text = _text(value)
    if text is None:
        return None
    try:
        return str(uuid.UUID(text))
    except ValueError:
        return text


def _cap(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --------------------------------------------------------------------------- identity


def entity_ref(event_type: str, payload: Mapping[str, Any], fallback_id: str | None = None) -> tuple[str, str]:
    """``(alerts.entity_type, alerts.entity_id)`` for the event."""
    if event_type.startswith("vuln."):
        return "vulnerability", _text(payload.get("cve_id")) or str(fallback_id)
    if event_type.startswith("ioc."):
        return "ioc", _uuid_text(payload.get("ioc_id")) or str(fallback_id)
    if event_type == "exposure.detected":
        return "exposure", _uuid_text(payload.get("exposure_id")) or str(fallback_id)
    if event_type == "feed.failed":
        return "feed_run", _text(payload.get("run_id")) or _text(payload.get("source_key")) or str(fallback_id)
    if event_type == "regional.asset_match":
        return "regional_incident", _uuid_text(payload.get("incident_id")) or str(fallback_id)
    raise ValueError("unsupported alert event type")


def entity_key(event_type: str, payload: Mapping[str, Any], fallback_id: str | None = None) -> str:
    _, entity_id = entity_ref(event_type, payload, fallback_id)
    asset = _uuid_text(payload.get("asset_id")) or "none"
    if event_type == "vuln.asset_match":
        return f"vuln:{entity_id}:asset:{asset}"
    if event_type == "ioc.asset_match":
        return f"ioc:{entity_id}:asset:{asset}"
    if event_type.startswith("vuln."):
        return f"vuln:{entity_id}"
    if event_type.startswith("ioc."):
        return f"ioc:{entity_id}"
    if event_type == "exposure.detected":
        return f"exposure:{entity_id}"
    if event_type == "regional.asset_match":
        return f"regional:{entity_id}:asset:{asset}"
    return f"feed:{_text(payload.get('source_key')) or entity_id}"


def fingerprint(rule_id: uuid.UUID | str, key: str) -> str:
    return hashlib.sha256(f"{rule_id}|{key}".encode()).hexdigest()


# --------------------------------------------------------------------------- text


def _cvss_text(payload: Mapping[str, Any]) -> str:
    cvss = cvss_of(payload)
    return "CVSS unknown" if cvss is None else f"CVSS {cvss:.1f}"


def _join(values: list[str], empty: str = "none") -> str:
    shown = values[:5]
    more = f" (+{len(values) - 5} more)" if len(values) > 5 else ""
    return (", ".join(shown) + more) if shown else empty


def _vuln_risk_sentences(payload: Mapping[str, Any]) -> str:
    out = ""
    if payload.get("kev") is True:
        out += " CISA lists it as exploited in the wild (KEV)."
    if ransomware_known(payload):
        out += " It is known to be used in ransomware campaigns."
    return out


def render(
    event_type: str,
    payload: Mapping[str, Any],
    *,
    asset_value: str | None = None,
    asset_criticality: int | None = None,
) -> tuple[str, str]:
    """``(title, summary)`` for a new alert."""
    asset = asset_value or "an organization asset"
    cve = _text(payload.get("cve_id")) or "unknown CVE"
    kev = payload.get("kev") is True
    if event_type == "vuln.asset_match":
        crit = f" (criticality {asset_criticality})" if asset_criticality else ""
        match = _text(payload.get("match_type")) or "inventory"
        title = f"{cve} ({_cvss_text(payload)}{', CISA KEV' if kev else ''}) affects {asset}"
        summary = f"{cve} affects {asset}{crit} via a {match} match. {_cvss_text(payload)}." + _vuln_risk_sentences(
            payload
        )
    elif event_type == "vuln.kev_added":
        name = _text(payload.get("kev_name"))
        title = f"New CISA KEV entry: {cve}" + (f" ({name})" if name else "")
        added, due = _text(payload.get("kev_date_added")), _text(payload.get("kev_due_date"))
        summary = (
            f"CISA added {cve} to the Known Exploited Vulnerabilities catalog"
            + (f" on {added}" if added else "")
            + (f"; federal remediation is due {due}" if due else "")
            + f". {_cvss_text(payload)}."
            + (" It is known to be used in ransomware campaigns." if ransomware_known(payload) else "")
        )
    elif event_type == "vuln.created":
        title = f"New vulnerability {cve} ({_cvss_text(payload)}{', CISA KEV' if kev else ''})"
        summary = (
            f"{cve} was published with {_cvss_text(payload)}. Vendors: {_join(strings(payload.get('vendors')))}; "
            f"products: {_join(strings(payload.get('products')))}." + _vuln_risk_sentences(payload)
        )
    elif event_type in ("ioc.asset_match", "ioc.created"):
        ioc_type = _text(payload.get("type")) or "indicator"
        value = _text(payload.get("value")) or "unknown value"
        confidence = _text(payload.get("confidence")) or "unknown"
        details = (
            f"confidence {confidence}; sources: {_join(strings(payload.get('sources')))}; "
            f"threat types: {_join(strings(payload.get('threat_types')))}; "
            f"malware: {_join(strings(payload.get('malware_families')))}"
        )
        short = _cap(value, VALUE_IN_TITLE_MAX)
        if event_type == "ioc.asset_match":
            title = f"Threat intelligence hit: {ioc_type} {short} matches {asset}"
            summary = f"The {ioc_type} indicator {_cap(value, 500)} ({details}) matches the organization asset {asset}."
        else:
            title = f"New {ioc_type} indicator {short} (confidence {confidence})"
            summary = f"A new {ioc_type} indicator {_cap(value, 500)} was ingested ({details})."
    elif event_type == "exposure.detected":
        if payload.get("is_sensitive") is True:
            title = f"Credential exposure on {asset} in a sensitive breach"
            summary = (
                f"An account on {asset} appears in a breach flagged as sensitive; "
                "breach details are restricted to authorized analysts."
            )
        else:
            breach = _text(payload.get("breach_name")) or "an unnamed"
            title = f"Credential exposure on {asset} in the {breach} breach"
            summary = (
                f"An account on {asset} appears in the {breach} breach "
                f"(data classes: {_join(strings(payload.get('data_classes')), 'unknown')})."
            )
            if payload.get("is_stealer_log") is True:
                summary += " The data comes from info-stealer malware logs, so the credentials are likely current."
            if payload.get("is_verified") is False:
                summary += " HIBP has not verified this breach."
    elif event_type == "regional.asset_match":
        category = (_text(payload.get("category")) or "other").replace("_", " ")
        countries = _join(strings(payload.get("countries")), "the region")
        claim = " (unconfirmed claim)" if payload.get("is_claim") is True else ""
        title = f"Regional {category} report mentions {asset}{claim}"
        summary = (
            f"A published regional threat report ({category}, {countries}) mentions the organization asset {asset}"
            f"{claim}. Review the regional incident for context; the report text is masked."
        )
    elif event_type == "feed.failed":
        source = _text(payload.get("source_key")) or "unknown"
        failures = _text(payload.get("consecutive_failures"))
        title = f"Feed {source} failing" + (f": {failures} consecutive failures" if failures else "")
        error = _text(payload.get("error"))
        summary = f"The {source} feed run failed" + (f" ({failures} consecutive failures)" if failures else "") + "."
        if error:
            summary += f" Last error: {_cap(error, 300)}"
    else:
        raise ValueError("unsupported alert event type")
    return _cap(title, TITLE_MAX), _cap(summary, SUMMARY_MAX)


# --------------------------------------------------------------------------- evidence


def _minimal(value: Any, limit: int = VALUE_MAX) -> Any:
    if isinstance(value, str):
        return _cap(value, limit)
    if isinstance(value, (list, tuple)):
        return [_minimal(v) for v in value[:LIST_MAX] if isinstance(v, (str, int, float, bool))]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _cap(str(value), limit)


def evidence(event_type: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """A minimal, PII-free subset of the payload kept on the alert."""
    if event_type == "exposure.detected":
        out: dict[str, Any] = {}
        exposure_id = _uuid_text(payload.get("exposure_id"))
        if exposure_id:
            out["exposure_id"] = exposure_id
        masked = _text(payload.get("email_masked"))
        if masked:
            out["email_masked"] = mask_email(masked)  # idempotent on masked forms; masks a full address
        return out
    keys = EVIDENCE_KEYS.get(event_type)
    if keys is None:
        raise ValueError("unsupported alert event type")
    return {
        key: _minimal(payload[key], ERROR_MAX if key == "error" else VALUE_MAX)
        for key in keys
        if key in payload and payload[key] is not None
    }
