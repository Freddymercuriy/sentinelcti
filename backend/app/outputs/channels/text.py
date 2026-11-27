"""Human-readable facts shared by the Slack and email renderings."""

from __future__ import annotations

from app.outputs.messages import Message

NONE = "—"


def facts(message: Message) -> list[tuple[str, str]]:
    if message.kind == "report":
        d = message.details
        period = f"{d.get('period_start') or NONE} to {d.get('period_end') or NONE}"
        sha = str(d.get("sha256") or NONE)
        return [
            ("Report", str(d.get("report_type") or NONE)),
            ("Format", str(d.get("format") or NONE).upper()),
            ("Period", period),
            ("SHA-256", sha),
        ]
    rows = [("Severity", message.severity.capitalize())]
    if message.kind == "alert":
        rows += [
            ("Risk score", f"{message.risk_score}/100" if message.risk_score is not None else NONE),
            ("Asset", message.asset or NONE),
            ("ATT&CK", ", ".join(message.attack_techniques) or NONE),
            ("Status", (message.status or NONE).replace("_", " ")),
        ]
    return rows


def subject(message: Message) -> str:
    text = f"[SentinelCTI] {message.severity.upper()}: {message.title}"
    text = " ".join(text.split())  # no header injection: CR/LF and tabs become spaces
    return text if len(text) <= 200 else text[:199] + "…"
