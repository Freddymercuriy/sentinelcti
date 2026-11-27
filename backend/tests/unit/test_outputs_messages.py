"""Notification messages built from Alert rows, error sanitizing and the delivery backoff schedule."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest

from app.models import Alert, Report
from app.outputs import delivery, messages
from app.outputs.sanitize import mask_emails, sanitize_error

CREATED = dt.datetime(2026, 11, 26, 8, 30, tzinfo=dt.UTC)


def make_alert_row(**kw) -> Alert:
    values = {
        "id": uuid.UUID("5f0c6f62-7c1e-4a4e-9f4e-0d6a1f0e2b11"),
        "event_type": "vuln.asset_match",
        "title": "CVE-2024-3400 (CVSS 10.0, CISA KEV) affects vpn.example.com",
        "summary": "PAN-OS GlobalProtect command injection (CVE-2024-3400) matches vpn.example.com.",
        "severity": "critical",
        "risk_score": 100,
        "status": "new",
        "attack_techniques": ["T1190"],
        "created_at": CREATED,
        "entity_type": "vulnerability",
        "entity_id": "CVE-2024-3400",
        "fingerprint": "f" * 64,
    }
    values.update(kw)
    return Alert(**values)


def test_alert_message_carries_alert_fields_and_link():
    alert = make_alert_row()
    msg = messages.alert_message(alert, "vpn.example.com")
    assert msg.kind == "alert"
    assert msg.id == str(alert.id)
    assert msg.event_type == "vuln.asset_match"
    assert msg.title == alert.title
    assert msg.severity == "critical"
    assert msg.risk_score == 100
    assert msg.status == "new"
    assert msg.asset == "vpn.example.com"
    assert msg.attack_techniques == ("T1190",)
    assert msg.link == f"http://testserver/alerts/{alert.id}"
    assert msg.occurred_at == CREATED


def test_alert_message_masks_email_addresses_in_free_text():
    alert = make_alert_row(
        title="Credential exposure for john.doe@corp.example.com", summary="Seen for a.b@corp.example.com twice"
    )
    msg = messages.alert_message(alert, None)
    assert "john.doe@" not in msg.title and "j***@corp.example.com" in msg.title
    assert msg.summary is not None and "a.b@" not in msg.summary and "a***@corp.example.com" in msg.summary
    assert msg.asset is None


def test_message_payload_is_json_safe_summary():
    alert = make_alert_row()
    payload = messages.alert_message(alert, "vpn.example.com").as_payload()
    assert payload == {
        "type": "alert",
        "id": str(alert.id),
        "event_type": "vuln.asset_match",
        "title": alert.title,
        "summary": alert.summary,
        "severity": "critical",
        "risk_score": 100,
        "status": "new",
        "asset": "vpn.example.com",
        "attack_techniques": ["T1190"],
        "url": f"http://testserver/alerts/{alert.id}",
        "occurred_at": "2026-11-26T08:30:00Z",
    }


def test_test_message_is_synthetic_and_low_noise():
    msg = messages.test_message("SOC Slack")
    assert msg.kind == "test"
    assert msg.event_type == "channel.test"
    assert msg.severity == "info"
    assert "SOC Slack" in msg.title
    assert msg.link == "http://testserver/settings/channels"
    assert uuid.UUID(msg.id)


def test_report_message_links_to_the_report_and_carries_details():
    report = Report(
        id=uuid.UUID(int=7),
        report_type="executive_summary",
        format="pdf",
        status="done",
        sha256="ab" * 32,
        size_bytes=2048,
        period_start=dt.datetime(2026, 11, 19, tzinfo=dt.UTC),
        period_end=dt.datetime(2026, 11, 26, tzinfo=dt.UTC),
        created_at=CREATED,
        expires_at=CREATED + dt.timedelta(days=90),
    )
    msg = messages.report_message(report, name="Weekly exec")
    assert msg.kind == "report" and msg.event_type == "report.ready" and msg.severity == "info"
    assert msg.link == f"http://testserver/reports/{report.id}"
    assert "Weekly exec" in msg.title
    assert msg.details == {
        "report_type": "executive_summary",
        "format": "pdf",
        "period_start": "2026-11-19T00:00:00Z",
        "period_end": "2026-11-26T00:00:00Z",
        "size_bytes": 2048,
        "sha256": "ab" * 32,
    }
    assert msg.as_payload()["details"]["report_type"] == "executive_summary"


def test_mask_emails():
    assert mask_emails("contact soc-team@example.org or x@y.example") == "contact s***@example.org or *@y.example"
    assert mask_emails("no address here") == "no address here"


# --------------------------------------------------------------------------- error sanitizing


def test_sanitize_error_removes_secrets_and_url_paths():
    hook = "https://hooks.slack.com/services/T0001/B0001/XXXXXXXXXXXXXXXXXXXXXXXX"
    raw = f"POST {hook} failed: 403 invalid_token; token=XXXXXXXXXXXXXXXXXXXXXXXX key s3cr3t-hmac-key"
    out = sanitize_error(raw, secrets=[hook, "s3cr3t-hmac-key"])
    assert "XXXXXXXXXXXXXXXXXXXXXXXX" not in out
    assert "s3cr3t-hmac-key" not in out
    assert "/services/" not in out
    assert "https://hooks.slack.com" in out
    assert "403 invalid_token" in out


def test_sanitize_error_strips_query_strings_and_authorization_values():
    out = sanitize_error(
        "HTTP 401 from https://splunk.example.com:8088/services/collector/event?token=abc "
        "Authorization: Splunk 0f3c2f1e-2b7d-4f5a-9d6e-6a7b8c9d0e1f"
    )
    assert "token=abc" not in out
    assert "0f3c2f1e" not in out
    assert "https://splunk.example.com:8088" in out


def test_sanitize_error_masks_emails_collapses_whitespace_and_truncates():
    out = sanitize_error("bounce for jane.roe@example.com\n\n  mailbox full" + "x" * 1000)
    assert "jane.roe@" not in out and "j***@example.com" in out
    assert "\n" not in out and "  " not in out
    assert len(out) <= 500


def test_sanitize_error_formats_exceptions_with_their_type():
    assert sanitize_error(ConnectionRefusedError(111, "Connection refused")).startswith("ConnectionRefusedError")


# --------------------------------------------------------------------------- backoff


@pytest.mark.parametrize(("attempt", "base"), [(1, 30), (2, 120), (3, 480), (4, 1800), (5, 7200), (9, 7200)])
def test_backoff_schedule_without_jitter(attempt, base):
    assert delivery.backoff_delay(attempt, rand=lambda: 0.5) == pytest.approx(base)


def test_backoff_jitter_is_bounded():
    assert delivery.backoff_delay(1, rand=lambda: 0.0) == pytest.approx(24)
    assert delivery.backoff_delay(1, rand=lambda: 0.999999) == pytest.approx(36, rel=1e-4)
    for _ in range(50):
        assert 96 <= delivery.backoff_delay(2) <= 144


def test_max_attempts_is_six():
    assert delivery.MAX_ATTEMPTS == 6
