"""CEF formatting (ArcSight CEF rev 25 escaping rules) and RFC 5424 / RFC 6587 syslog framing."""

from __future__ import annotations

import datetime as dt
import re
import uuid

import pytest

from app import __version__
from app.outputs import cef
from app.outputs.messages import Message

TS = dt.datetime(2026, 11, 26, 8, 30, 0, 123000, tzinfo=dt.UTC)


def split_header(line: str) -> tuple[list[str], str]:
    """Split ``CEF:0|...|sev|ext`` on unescaped pipes (7 header fields + extension)."""
    fields, buf, i = [], "", 0
    while i < len(line) and len(fields) < 7:
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            buf += line[i : i + 2]
            i += 2
            continue
        if ch == "|":
            fields.append(buf)
            buf = ""
        else:
            buf += ch
        i += 1
    return fields, line[i:]


def parse_extension(ext: str) -> dict[str, str]:
    """Keys are ``\\w+=`` preceded by start or a space; ``\\=`` inside values is escaped."""
    out: dict[str, str] = {}
    for match in re.finditer(r"(?:^| )(\w+)=((?:\\.|[^\\])*?)(?= \w+=|$)", ext):
        out[match.group(1)] = match.group(2)
    return out


def unescape_ext(value: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "r": "\r"}.get(m.group(1), m.group(1)), value)


# --------------------------------------------------------------------------- escaping


def test_header_escapes_backslash_then_pipe_and_flattens_newlines():
    assert cef.escape_header("Palo|Alto\\PAN") == "Palo\\|Alto\\\\PAN"
    assert cef.escape_header("line1\r\nline2\nline3") == "line1 line2 line3"
    assert cef.escape_header("a=b") == "a=b"  # equal signs need no escaping in the header


def test_extension_escapes_backslash_equals_and_newlines_but_not_pipes():
    assert cef.escape_extension("a=b") == "a\\=b"
    assert cef.escape_extension("C:\\temp") == "C:\\\\temp"
    assert cef.escape_extension("x\r\ny\nz") == "x\\r\\ny\\nz"
    assert cef.escape_extension("a|b") == "a|b"
    assert cef.escape_extension("\\=") == "\\\\\\="


@pytest.mark.parametrize(
    ("severity", "expected"), [("info", 1), ("low", 3), ("medium", 5), ("high", 8), ("critical", 10), ("bogus", 0)]
)
def test_cef_severity_maps_to_0_10(severity, expected):
    assert cef.cef_severity(severity) == expected


def test_format_event_builds_header_and_extension():
    line = cef.format_event(
        event_class="vuln.asset_match",
        name="CVE-2024-3400 | PAN-OS",
        severity="critical",
        extensions=[("rt", 1764145800123), ("msg", "a=b\nc"), ("cs1Label", "asset"), ("cs1", None)],
    )
    header, ext = split_header(line)
    assert header == [
        "CEF:0",
        "SentinelCTI",
        "SentinelCTI",
        __version__,
        "vuln.asset_match",
        "CVE-2024-3400 \\| PAN-OS",
        "10",
    ]
    assert ext == "rt=1764145800123 msg=a\\=b\\nc cs1Label=asset"  # None values are omitted


def test_format_event_rejects_invalid_extension_keys():
    with pytest.raises(ValueError):
        cef.format_event(event_class="x", name="y", severity="low", extensions=[("bad key", "v")])


# --------------------------------------------------------------------------- messages -> CEF


def alert_msg(**kw) -> Message:
    values = {
        "kind": "alert",
        "id": str(uuid.UUID(int=1)),
        "event_type": "vuln.asset_match",
        "title": "CVE-2024-3400 (CVSS 10.0, CISA KEV) affects vpn.example.com",
        "severity": "critical",
        "link": f"http://testserver/alerts/{uuid.UUID(int=1)}",
        "occurred_at": TS,
        "summary": "PAN-OS GlobalProtect command injection; vendor=paloaltonetworks",
        "risk_score": 100,
        "status": "new",
        "asset": "vpn.example.com",
        "attack_techniques": ("T1190", "T1059"),
    }
    values.update(kw)
    return Message(**values)


def test_message_to_cef_carries_alert_fields():
    header, ext = split_header(cef.message_to_cef(alert_msg()))
    assert header[4] == "vuln.asset_match"
    assert header[5] == "CVE-2024-3400 (CVSS 10.0, CISA KEV) affects vpn.example.com"
    assert header[6] == "10"
    fields = {k: unescape_ext(v) for k, v in parse_extension(ext).items()}
    assert fields["rt"] == str(int(TS.timestamp() * 1000))
    assert fields["externalId"] == str(uuid.UUID(int=1))
    assert fields["cat"] == "alert"
    assert fields["msg"] == "PAN-OS GlobalProtect command injection; vendor=paloaltonetworks"
    assert (fields["cn1Label"], fields["cn1"]) == ("riskScore", "100")
    assert (fields["cs1Label"], fields["cs1"]) == ("attackTechniques", "T1190,T1059")
    assert (fields["cs2Label"], fields["cs2"]) == ("asset", "vpn.example.com")
    assert (fields["cs3Label"], fields["cs3"]) == ("url", f"http://testserver/alerts/{uuid.UUID(int=1)}")
    assert (fields["cs4Label"], fields["cs4"]) == ("status", "new")


def test_message_to_cef_for_report_ready_event():
    msg = alert_msg(
        kind="report",
        event_type="report.ready",
        title="Report ready: Weekly exec",
        severity="info",
        summary=None,
        risk_score=None,
        status=None,
        asset=None,
        attack_techniques=(),
        link="http://testserver/reports/abc",
        details={"report_type": "executive_summary", "format": "pdf", "sha256": "ab" * 32},
    )
    header, ext = split_header(cef.message_to_cef(msg))
    assert header[4:] == ["report.ready", "Report ready: Weekly exec", "1"]
    fields = parse_extension(ext)
    assert fields["cat"] == "report"
    assert fields["cs3"] == "http://testserver/reports/abc"
    assert (fields["cs4Label"], fields["cs4"]) == ("reportType", "executive_summary")
    assert (fields["cs5Label"], fields["cs5"]) == ("format", "pdf")
    assert (fields["cs6Label"], fields["cs6"]) == ("sha256", "ab" * 32)
    assert "cn1" not in fields and "cs1" not in fields


# --------------------------------------------------------------------------- syslog framing


@pytest.mark.parametrize(
    ("severity", "pri"), [("critical", 82), ("high", 83), ("medium", 84), ("low", 85), ("info", 86)]
)
def test_rfc5424_priority_uses_security_facility(severity, pri):
    frame = cef.rfc5424("CEF:0|x", severity=severity, msgid="alert", hostname="worker-1", timestamp=TS)
    assert frame.startswith(f"<{pri}>1 ".encode())


def test_rfc5424_header_layout():
    frame = cef.rfc5424("CEF:0|a|b", severity="high", msgid="alert", hostname="worker-1", timestamp=TS)
    assert frame == b"<83>1 2026-11-26T08:30:00.123Z worker-1 sentinelcti - alert - CEF:0|a|b"


def test_rfc5424_sanitizes_hostname_and_msgid():
    frame = cef.rfc5424("m", severity="low", msgid="report ready", hostname="bad host\u00e9", timestamp=TS)
    parts = frame.decode().split(" ")
    assert parts[2] == "bad-host-"
    assert parts[5] == "report-ready"
    assert cef.rfc5424("m", severity="low", msgid="x", hostname="", timestamp=TS).decode().split(" ")[2] == "-"


def test_octet_counting_uses_byte_length():
    assert cef.octet_frame(b"abc") == b"3 abc"
    payload = "caf\u00e9".encode()
    assert cef.octet_frame(payload) == b"5 " + payload
