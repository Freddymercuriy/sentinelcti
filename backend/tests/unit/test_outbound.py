import email

import httpx
import pytest

from app.core import mailer
from app.core.http import OutboundHTTPError, ResponseTooLarge, fetch, outbound_client, request_with_retries


async def no_sleep(_: float) -> None:
    return None


async def test_outbound_client_sets_user_agent_and_does_not_follow_redirects(respx_mock):
    route = respx_mock.get("https://api.example.com/x").respond(302, headers={"Location": "https://evil.example/"})
    async with outbound_client() as client:
        res = await fetch(client, "GET", "https://api.example.com/x")
    assert res.status_code == 302
    assert route.calls.last.request.headers["User-Agent"].startswith("SentinelCTI/")


async def test_fetch_enforces_declared_size_limit(respx_mock):
    respx_mock.get("https://api.example.com/big").respond(200, content=b"x" * 100, headers={"Content-Length": "100"})
    async with outbound_client() as client:
        with pytest.raises(ResponseTooLarge):
            await fetch(client, "GET", "https://api.example.com/big", max_bytes=10)


async def test_fetch_enforces_streamed_size_limit(respx_mock):
    respx_mock.get("https://api.example.com/stream").mock(
        return_value=httpx.Response(200, stream=httpx.ByteStream(b"y" * 50))
    )
    async with outbound_client() as client:
        with pytest.raises(ResponseTooLarge):
            await fetch(client, "GET", "https://api.example.com/stream", max_bytes=20)


async def test_fetch_result_helpers(respx_mock):
    respx_mock.get("https://api.example.com/ok").respond(200, json={"a": 1})
    respx_mock.get("https://api.example.com/err?key=SECRET").respond(500, text="boom")
    async with outbound_client() as client:
        ok = await fetch(client, "GET", "https://api.example.com/ok")
        assert ok.json() == {"a": 1}
        ok.raise_for_status()
        err = await fetch(client, "GET", "https://api.example.com/err?key=SECRET")
    with pytest.raises(OutboundHTTPError) as exc:
        err.raise_for_status()
    assert exc.value.status_code == 500
    assert "SECRET" not in str(exc.value)


async def test_retries_honour_retry_after_on_429(respx_mock):
    sleeps: list[float] = []

    async def record_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    route = respx_mock.get("https://api.example.com/limited")
    route.side_effect = [
        httpx.Response(429, headers={"Retry-After": "7"}),
        httpx.Response(503),
        httpx.Response(200, json={"ok": True}),
    ]
    async with outbound_client() as client:
        res = await request_with_retries(
            client, "GET", "https://api.example.com/limited", attempts=4, sleep=record_sleep
        )
    assert res.json() == {"ok": True}
    assert sleeps[0] == 7
    assert len(sleeps) == 2


async def test_retries_give_up_and_return_last_response(respx_mock):
    respx_mock.get("https://api.example.com/down").respond(503)
    async with outbound_client() as client:
        res = await request_with_retries(client, "GET", "https://api.example.com/down", attempts=3, sleep=no_sleep)
    assert res.status_code == 503


async def test_transport_errors_are_retried_then_raised(respx_mock):
    route = respx_mock.get("https://api.example.com/flaky")
    route.side_effect = [httpx.ConnectError("refused"), httpx.Response(200, text="ok")]
    async with outbound_client() as client:
        res = await request_with_retries(client, "GET", "https://api.example.com/flaky", attempts=2, sleep=no_sleep)
    assert res.text == "ok"
    respx_mock.get("https://api.example.com/dead").mock(side_effect=httpx.ConnectError("refused"))
    async with outbound_client() as client:
        with pytest.raises(httpx.ConnectError):
            await request_with_retries(client, "GET", "https://api.example.com/dead", attempts=2, sleep=no_sleep)


async def test_mailer_sends_via_smtp(monkeypatch, settings_env):
    settings_env(smtp_host="mail.example.com", smtp_port=2525, smtp_from="sentinel@example.com", smtp_starttls=False)
    sent = {}

    async def fake_send(message, **kwargs):
        sent["message"] = message
        sent["kwargs"] = kwargs

    monkeypatch.setattr(mailer.aiosmtplib, "send", fake_send)
    await mailer.send_email(
        ["soc@example.com"],
        "Critical alert",
        "body text",
        html="<p>body</p>",
        attachments=[("report.csv", b"a,b\n", "text/csv")],
    )
    msg = email.message_from_bytes(sent["message"].as_bytes())
    assert msg["To"] == "soc@example.com" and msg["From"] == "sentinel@example.com"
    assert msg["Subject"] == "Critical alert"
    assert sent["kwargs"]["hostname"] == "mail.example.com" and sent["kwargs"]["port"] == 2525
    assert [p.get_filename() for p in msg.walk() if p.get_filename()] == ["report.csv"]


@pytest.mark.parametrize(
    ("to", "subject"),
    [(["soc@example.com"], "Hi\r\nBcc: victim@example.com"), (["not-an-email"], "ok"), ([], "ok")],
)
async def test_mailer_rejects_header_injection_and_bad_recipients(monkeypatch, settings_env, to, subject):
    settings_env(smtp_host="mail.example.com")
    monkeypatch.setattr(mailer.aiosmtplib, "send", lambda *a, **k: None)
    with pytest.raises(ValueError):
        await mailer.send_email(to, subject, "text")


async def test_mailer_requires_configuration(settings_env):
    settings_env(smtp_host="")
    with pytest.raises(mailer.MailerNotConfigured):
        await mailer.send_email(["soc@example.com"], "s", "t")
