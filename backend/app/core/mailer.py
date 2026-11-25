"""SMTP mailer (alerts, scheduled reports, reset notices). Refuses header injection and bad addresses."""

from __future__ import annotations

from collections.abc import Sequence
from email.message import EmailMessage

import aiosmtplib
from email_validator import EmailNotValidError, validate_email

from app.config import get_settings


class MailerNotConfigured(RuntimeError):
    pass


def _clean_header(value: str, field: str) -> str:
    if "\r" in value or "\n" in value:
        raise ValueError(f"{field} must not contain line breaks")
    return value


def _check_recipients(recipients: Sequence[str]) -> list[str]:
    if not recipients:
        raise ValueError("at least one recipient is required")
    out = []
    for addr in recipients:
        _clean_header(addr, "recipient")
        try:
            out.append(validate_email(addr, check_deliverability=False).normalized)
        except EmailNotValidError:
            raise ValueError("invalid recipient address") from None
    return out


async def send_email(
    to: Sequence[str],
    subject: str,
    text: str,
    *,
    html: str | None = None,
    attachments: Sequence[tuple[str, bytes, str]] = (),
) -> None:
    s = get_settings()
    if not s.smtp_host:
        raise MailerNotConfigured("SMTP is not configured (SENTINEL_SMTP_HOST)")
    recipients = _check_recipients(to)
    msg = EmailMessage()
    msg["From"] = _clean_header(s.smtp_from, "from")
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = _clean_header(subject, "subject")[:250]
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    for filename, data, mime in attachments:
        maintype, _, subtype = mime.partition("/")
        msg.add_attachment(
            data, maintype=maintype, subtype=subtype or "octet-stream", filename=_clean_header(filename, "filename")
        )
    await aiosmtplib.send(
        msg,
        hostname=s.smtp_host,
        port=s.smtp_port,
        username=s.smtp_username,
        password=s.smtp_password.get_secret_value() if s.smtp_password else None,
        start_tls=s.smtp_starttls and not s.smtp_tls,
        use_tls=s.smtp_tls,
        timeout=30,
    )
