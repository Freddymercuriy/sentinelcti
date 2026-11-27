"""ArcSight CEF (rev 25) formatting and RFC 5424 syslog framing for the ``syslog_cef`` channel.

    CEF:0|SentinelCTI|SentinelCTI|<version>|<event class>|<name>|<severity 0-10>|<extension>

* Header fields escape ``\\`` and ``|``; line breaks are flattened to spaces (a header is one line).
* Extension values escape ``\\`` and ``=`` and encode CR/LF as ``\\r``/``\\n``; pipes need no escaping.
  Keys must be ``[A-Za-z0-9_]+``; ``None`` values are omitted.
* Frames are RFC 5424 with facility 10 (security/authorization); TCP and TLS add RFC 6587 octet counting.
"""

from __future__ import annotations

import datetime as dt
import re
import socket
from collections.abc import Iterable
from typing import Any

from app import __version__
from app.outputs.messages import Message

VENDOR = "SentinelCTI"
PRODUCT = "SentinelCTI"
APP_NAME = "sentinelcti"
FACILITY_SECURITY = 10
CEF_SEVERITY = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}
SYSLOG_SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}
_KEY_RE = re.compile(r"^[A-Za-z0-9_]+$")
_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def escape_header(value: Any) -> str:
    text = str(value).replace("\\", "\\\\").replace("|", "\\|")
    return _LINE_BREAK.sub(" ", text)


def escape_extension(value: Any) -> str:
    text = str(value).replace("\\", "\\\\").replace("=", "\\=")
    return text.replace("\r", "\\r").replace("\n", "\\n")


def cef_severity(severity: str) -> int:
    return CEF_SEVERITY.get(severity, 0)


def format_event(*, event_class: str, name: str, severity: str, extensions: Iterable[tuple[str, Any]] = ()) -> str:
    parts = []
    for key, value in extensions:
        if not _KEY_RE.match(key):
            raise ValueError(f"invalid CEF extension key {key!r}")
        if value is None:
            continue
        parts.append(f"{key}={escape_extension(value)}")
    header = "|".join(
        [
            "CEF:0",
            escape_header(VENDOR),
            escape_header(PRODUCT),
            escape_header(__version__),
            escape_header(event_class),
            escape_header(name),
            str(cef_severity(severity)),
        ]
    )
    return f"{header}|{' '.join(parts)}"


def _labelled(slot: str, label: str, value: Any) -> list[tuple[str, Any]]:
    if value is None or value == "":
        return []
    return [(f"{slot}Label", label), (slot, value)]


def message_to_cef(message: Message) -> str:
    ext: list[tuple[str, Any]] = [
        ("rt", int(message.occurred_at.timestamp() * 1000)),
        ("externalId", message.id),
        ("cat", message.kind),
        ("msg", message.summary),
    ]
    ext += _labelled("cn1", "riskScore", message.risk_score)
    ext += _labelled("cs1", "attackTechniques", ",".join(message.attack_techniques) or None)
    ext += _labelled("cs2", "asset", message.asset)
    ext += _labelled("cs3", "url", message.link)
    if message.kind == "report":
        ext += _labelled("cs4", "reportType", message.details.get("report_type"))
        ext += _labelled("cs5", "format", message.details.get("format"))
        ext += _labelled("cs6", "sha256", message.details.get("sha256"))
    else:
        ext += _labelled("cs4", "status", message.status)
    return format_event(event_class=message.event_type, name=message.title, severity=message.severity, extensions=ext)


def _printable_token(value: str, limit: int) -> str:
    """RFC 5424 header tokens: PRINTUSASCII (33-126), ``-`` when empty."""
    token = "".join(ch if 33 <= ord(ch) <= 126 else "-" for ch in value)[:limit]
    return token or "-"


def _timestamp(ts: dt.datetime) -> str:
    ts = ts.astimezone(dt.UTC)
    return ts.strftime("%Y-%m-%dT%H:%M:%S") + f".{ts.microsecond // 1000:03d}Z"


def rfc5424(
    message: str,
    *,
    severity: str,
    msgid: str,
    hostname: str | None = None,
    timestamp: dt.datetime | None = None,
) -> bytes:
    pri = FACILITY_SECURITY * 8 + SYSLOG_SEVERITY.get(severity, 6)
    host = _printable_token(socket.gethostname() if hostname is None else hostname, 255)
    header = f"<{pri}>1 {_timestamp(timestamp or dt.datetime.now(dt.UTC))} {host} {APP_NAME} - "
    return f"{header}{_printable_token(msgid, 32)} - {message}".encode()


def octet_frame(frame: bytes) -> bytes:
    """RFC 6587 §3.4.1 octet counting (used for TCP and TLS transports)."""
    return f"{len(frame)} ".encode() + frame
