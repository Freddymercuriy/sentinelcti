"""Channel-neutral notification messages.

Messages are built only from the Alert row (plus the asset value) or a Report row: title, summary, severity,
risk, status, ATT&CK ids and a link into the UI. E-mail addresses in free text are masked, evidence and
score breakdowns are never copied, and secrets never reach a message.
"""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass, field
from typing import Any

from app.config import get_settings
from app.models import Alert, Report, utcnow
from app.outputs.sanitize import mask_emails

TITLE_LIMIT = 300
SUMMARY_LIMIT = 2000


def iso_z(ts: dt.datetime | None) -> str | None:
    if ts is None:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.UTC)
    return ts.astimezone(dt.UTC).isoformat().replace("+00:00", "Z")


def _clip(text: str | None, limit: int) -> str | None:
    if text is None:
        return None
    text = mask_emails(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


@dataclass(frozen=True)
class Message:
    kind: str  # alert | report | test
    id: str
    event_type: str
    title: str
    severity: str
    link: str
    occurred_at: dt.datetime
    summary: str | None = None
    risk_score: int | None = None
    status: str | None = None
    asset: str | None = None
    attack_techniques: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)
    # (filename, bytes, mime) — only the email channel uses attachments (opt-in report files).
    attachments: tuple[tuple[str, bytes, str], ...] = field(default=(), repr=False, compare=False)

    def as_payload(self) -> dict[str, Any]:
        """JSON summary sent to webhooks and Splunk (``details`` only when present)."""
        payload: dict[str, Any] = {
            "type": self.kind,
            "id": self.id,
            "event_type": self.event_type,
            "title": self.title,
            "summary": self.summary,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "status": self.status,
            "asset": self.asset,
            "attack_techniques": list(self.attack_techniques),
            "url": self.link,
            "occurred_at": iso_z(self.occurred_at),
        }
        if self.details:
            payload["details"] = dict(self.details)
        return payload


def _base_url() -> str:
    return get_settings().public_base_url.rstrip("/")


def alert_link(alert_id: uuid.UUID | str) -> str:
    return f"{_base_url()}/alerts/{alert_id}"


def report_link(report_id: uuid.UUID | str) -> str:
    return f"{_base_url()}/reports/{report_id}"


def alert_message(alert: Alert, asset_value: str | None) -> Message:
    return Message(
        kind="alert",
        id=str(alert.id),
        event_type=alert.event_type,
        title=_clip(alert.title, TITLE_LIMIT) or "",
        severity=alert.severity,
        link=alert_link(alert.id),
        occurred_at=alert.created_at or utcnow(),
        summary=_clip(alert.summary, SUMMARY_LIMIT),
        risk_score=alert.risk_score,
        status=alert.status,
        asset=_clip(asset_value, TITLE_LIMIT),
        attack_techniques=tuple(alert.attack_techniques or ()),
    )


def test_message(channel_name: str) -> Message:
    return Message(
        kind="test",
        id=str(uuid.uuid4()),
        event_type="channel.test",
        title=f"SentinelCTI test notification for channel {_clip(channel_name, 200)}",
        severity="info",
        link=f"{_base_url()}/settings/channels",
        occurred_at=utcnow(),
        summary="This is a synthetic test message. No action is required.",
    )


test_message.__test__ = False  # type: ignore[attr-defined]  # not a pytest test


def report_message(report: Report, *, name: str | None = None) -> Message:
    label = name or report.report_type.replace("_", " ")
    period = f"{iso_z(report.period_start)} to {iso_z(report.period_end)}"
    return Message(
        kind="report",
        id=str(report.id),
        event_type="report.ready",
        title=_clip(f"Report ready: {label}", TITLE_LIMIT) or "",
        severity="info",
        link=report_link(report.id),
        occurred_at=report.created_at or utcnow(),
        summary=f"{report.report_type} ({report.format}) for {period}",
        details={
            "report_type": report.report_type,
            "format": report.format,
            "period_start": iso_z(report.period_start),
            "period_end": iso_z(report.period_end),
            "size_bytes": report.size_bytes,
            "sha256": report.sha256,
        },
    )
