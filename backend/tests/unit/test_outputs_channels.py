"""Channel classes: save-time validation (incl. SSRF) and send() for Slack, email, webhook and Splunk HEC.

HTTP is mocked with respx; DNS is faked (tests.helpers.outputs_factories.fake_dns); SMTP is a local fake that
captures the message handed to aiosmtplib by app.core.mailer.send_email.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time

import httpx
import pytest
import respx

from app.core import mailer, ssrf
from app.outputs import channels
from app.outputs.channels import ChannelConfigError, DeliveryError
from app.outputs.channels.webhook import sign
from tests.helpers.outputs_factories import HEC_TOKEN, HMAC_KEY, SLACK_HOOK, fake_dns, fixture, sample_message

SLACK = fixture("slack_webhook_responses.json")
HEC = fixture("splunk_hec_responses.json")
HEC_URL = "https://splunk.example.com:8088/services/collector/event"
HOOK_URL = "https://soar.example.com/hooks/sentinel"


@pytest.fixture
def dns(monkeypatch):
    return fake_dns(monkeypatch)


def slack_response(name: str) -> httpx.Response:
    spec = SLACK[name]
    return httpx.Response(spec["status"], headers=spec["headers"], text=spec["body"])


def hec_response(name: str) -> httpx.Response:
    return httpx.Response(HEC[name]["status"], json=HEC[name]["body"])


def test_registry_has_one_class_per_channel_type():
    from app.models.alerting import CHANNEL_TYPES

    assert set(channels.CHANNEL_CLASSES) == set(CHANNEL_TYPES)
    with pytest.raises(ChannelConfigError):
        channels.channel_class("pagerduty")


# --------------------------------------------------------------------------- slack


async def test_slack_accepts_an_incoming_webhook_url(dns):
    assert await channels.channel_class("slack").validate_config({}, SLACK_HOOK) == {}


@pytest.mark.parametrize(
    "secret",
    [
        None,
        "",
        "http://hooks.slack.com/services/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",
        "https://hooks.slack.com.evil.example/services/T0/B0/x",
        "https://hooks.slack.com/workflows/T0/A0/1/x",
        "https://example.com/services/T0/B0/x",
        "https://hooks.slack.com/services/T0/B0/x?redirect=https://evil.example",
    ],
)
async def test_slack_rejects_anything_but_a_slack_services_url(dns, secret):
    with pytest.raises(ChannelConfigError):
        await channels.channel_class("slack").validate_config({}, secret)


async def test_slack_rejects_unknown_config_keys(dns):
    with pytest.raises(ChannelConfigError) as err:
        await channels.channel_class("slack").validate_config({"channel": "#soc"}, SLACK_HOOK)
    assert err.value.details and err.value.details[0]["loc"][0] == "config"


async def test_slack_save_time_ssrf_check(dns):
    dns["hooks.slack.com"] = ["10.1.2.3"]
    with pytest.raises(ChannelConfigError, match="non-public"):
        await channels.channel_class("slack").validate_config({}, SLACK_HOOK)


@respx.mock
async def test_slack_posts_block_kit_with_plain_text_fallback(dns):
    route = respx.post(SLACK_HOOK).mock(return_value=slack_response("ok"))
    await channels.build_channel("slack", {}, SLACK_HOOK).send(sample_message())

    body = json.loads(route.calls.last.request.content)
    link = "http://testserver/alerts/5f0c6f62-7c1e-4a4e-9f4e-0d6a1f0e2b11"
    assert "CRITICAL" in body["text"] and "CVE-2024-3400" in body["text"] and link in body["text"]
    blocks = body["blocks"]
    assert blocks[0]["type"] == "header" and "CVE-2024-3400" in blocks[0]["text"]["text"]
    assert len(blocks[0]["text"]["text"]) <= 150
    fields = " ".join(f["text"] for b in blocks if b["type"] == "section" for f in b.get("fields", []))
    for expected in ("Critical", "100", "vpn.example.com", "T1190", "T1059"):
        assert expected in fields
    buttons = [e for b in blocks if b["type"] == "actions" for e in b["elements"]]
    assert buttons[0]["url"] == link


@respx.mock
async def test_slack_escapes_mrkdwn_control_characters(dns):
    route = respx.post(SLACK_HOOK).mock(return_value=slack_response("ok"))
    msg = sample_message(summary="<!channel> look at <https://evil.example|this> & that")
    await channels.build_channel("slack", {}, SLACK_HOOK).send(msg)
    raw = route.calls.last.request.content.decode()
    assert "<!channel>" not in raw and "&lt;!channel&gt;" in raw and "&amp; that" in raw


@respx.mock
async def test_slack_error_responses_raise_with_the_slack_error_code(dns):
    respx.post(SLACK_HOOK).mock(return_value=slack_response("invalid_token"))
    with pytest.raises(DeliveryError, match=r"403.*invalid_token"):
        await channels.build_channel("slack", {}, SLACK_HOOK).send(sample_message())


@respx.mock
async def test_slack_send_time_ssrf_check_blocks_dns_rebinding(dns):
    route = respx.post(SLACK_HOOK).mock(return_value=slack_response("ok"))
    dns["hooks.slack.com"] = ["169.254.169.254"]
    with pytest.raises(ssrf.UnsafeDestination):
        await channels.build_channel("slack", {}, SLACK_HOOK).send(sample_message())
    assert not route.called


# --------------------------------------------------------------------------- email


async def test_email_normalizes_and_dedupes_recipients():
    config = await channels.channel_class("email").validate_config(
        {"recipients": ["SOC@Example.com", "soc@example.com", "ciso@example.org"]}, None
    )
    assert config == {"recipients": ["SOC@example.com", "ciso@example.org"]}


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"recipients": []},
        {"recipients": ["not-an-address"]},
        {"recipients": ["soc@example.com\r\nBcc: attacker@evil.example"]},
        {"recipients": [f"soc{i}@example.com" for i in range(21)]},
        {"recipients": ["soc@example.com"], "smtp_host": "smtp.evil.example"},
    ],
)
async def test_email_rejects_invalid_recipient_lists(config):
    with pytest.raises(ChannelConfigError):
        await channels.channel_class("email").validate_config(config, None)


async def test_email_takes_no_secret():
    with pytest.raises(ChannelConfigError):
        await channels.channel_class("email").validate_config({"recipients": ["soc@example.com"]}, "smtp-password")


@pytest.fixture
def smtp(monkeypatch, settings_env):
    """Local SMTP fake: capture what app.core.mailer hands to aiosmtplib."""
    settings_env(smtp_host="smtp.example.com", smtp_from="sentinel@example.com")
    sent = []

    async def fake_send(message, **kwargs):
        sent.append((message, kwargs))
        return {}, "250 OK"

    monkeypatch.setattr(mailer.aiosmtplib, "send", fake_send)
    return sent


async def test_email_sends_text_and_escaped_html_through_the_mailer(smtp):
    msg = sample_message(title="<script>alert(1)</script> on vpn.example.com")
    await channels.build_channel("email", {"recipients": ["soc@example.com"]}, None).send(msg)

    ((message, kwargs),) = smtp
    assert kwargs["hostname"] == "smtp.example.com"
    assert message["To"] == "soc@example.com"
    assert message["Subject"].startswith("[SentinelCTI] CRITICAL")
    text = message.get_body(("plain",)).get_content()
    html = message.get_body(("html",)).get_content()
    assert "<script>alert(1)</script>" in text
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "http://testserver/alerts/5f0c6f62-7c1e-4a4e-9f4e-0d6a1f0e2b11" in html
    assert "Risk score: 100" in text and "T1190" in text


async def test_email_never_includes_full_addresses_from_alert_text(smtp):
    msg = sample_message(title="Credential exposure for john.doe@corp.example.com")
    await channels.build_channel("email", {"recipients": ["soc@example.com"]}, None).send(msg)
    ((message, _),) = smtp
    assert "john.doe@" not in message.as_string()


async def test_email_without_smtp_settings_raises():
    with pytest.raises(mailer.MailerNotConfigured):
        await channels.build_channel("email", {"recipients": ["soc@example.com"]}, None).send(sample_message())


# --------------------------------------------------------------------------- webhook


async def test_webhook_requires_https_public_url_and_a_signing_key(dns):
    cls = channels.channel_class("webhook")
    assert await cls.validate_config({"url": HOOK_URL}, HMAC_KEY) == {"url": HOOK_URL}
    for config, secret in [
        ({"url": HOOK_URL}, None),
        ({"url": HOOK_URL}, "short"),
        ({"url": "http://soar.example.com/hook"}, HMAC_KEY),
        ({"url": "https://10.0.0.5/hook"}, HMAC_KEY),
        ({"url": "https://user:pw@soar.example.com/hook"}, HMAC_KEY),
        ({"url": "https://unknown.example.net/hook"}, HMAC_KEY),
        ({}, HMAC_KEY),
    ]:
        with pytest.raises(ChannelConfigError):
            await cls.validate_config(config, secret)


async def test_webhook_private_destination_allowed_when_admin_allowlisted(dns, settings_env):
    settings_env(outbound_allow_private_hosts=["soar.internal.example"])
    dns["soar.internal.example"] = ["10.20.0.15"]
    config = {"url": "https://soar.internal.example/hook"}
    assert await channels.channel_class("webhook").validate_config(config, HMAC_KEY) == config


@respx.mock
async def test_webhook_signs_the_exact_bytes_sent(dns):
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(204))
    before = int(time.time())
    msg = sample_message()
    await channels.build_channel("webhook", {"url": HOOK_URL}, HMAC_KEY).send(msg)

    request = route.calls.last.request
    ts = request.headers["X-Sentinel-Timestamp"]
    assert ts.isdigit() and before <= int(ts) <= int(time.time())
    expected = hmac.new(HMAC_KEY.encode(), f"{ts}.".encode() + request.content, hashlib.sha256).hexdigest()
    assert request.headers["X-Sentinel-Signature"] == f"sha256={expected}"
    assert sign(HMAC_KEY, ts, request.content) == expected
    assert request.headers["content-type"] == "application/json"
    assert json.loads(request.content) == msg.as_payload()


@respx.mock
async def test_webhook_does_not_follow_redirects(dns):
    route = respx.post(HOOK_URL).mock(
        return_value=httpx.Response(307, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
    )
    metadata = respx.route(host="169.254.169.254").mock(return_value=httpx.Response(200))
    with pytest.raises(DeliveryError, match="307"):
        await channels.build_channel("webhook", {"url": HOOK_URL}, HMAC_KEY).send(sample_message())
    assert route.call_count == 1 and not metadata.called


@respx.mock
async def test_webhook_non_2xx_is_a_failure(dns):
    respx.post(HOOK_URL).mock(return_value=httpx.Response(500, text="upstream exploded"))
    with pytest.raises(DeliveryError, match="500"):
        await channels.build_channel("webhook", {"url": HOOK_URL}, HMAC_KEY).send(sample_message())


@respx.mock
async def test_webhook_send_time_ssrf_check(dns):
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(200))
    dns["soar.example.com"] = ["127.0.0.1"]
    with pytest.raises(ssrf.UnsafeDestination):
        await channels.build_channel("webhook", {"url": HOOK_URL}, HMAC_KEY).send(sample_message())
    assert not route.called


# --------------------------------------------------------------------------- splunk hec


async def test_splunk_config_is_normalized_and_validated(dns):
    cls = channels.channel_class("splunk_hec")
    config = await cls.validate_config(
        {"url": "https://splunk.example.com:8088/services/collector/event/", "index": "security"}, HEC_TOKEN
    )
    assert config == {"url": "https://splunk.example.com:8088", "index": "security"}
    for config, secret in [
        ({"url": "https://splunk.example.com:8088"}, None),
        ({"url": "https://splunk.example.com:8088"}, "not a token!"),
        ({"url": "https://splunk.example.com:8088", "index": "Bad Index"}, HEC_TOKEN),
        ({"url": "https://splunk.example.com:8088", "sourcetype": "a b"}, HEC_TOKEN),
        ({"url": "https://splunk.example.com:8088?token=x"}, HEC_TOKEN),
        ({"url": "http://splunk.example.com:8088"}, HEC_TOKEN),
        ({"url": "https://192.168.1.20:8088"}, HEC_TOKEN),
    ]:
        with pytest.raises(ChannelConfigError):
            await cls.validate_config(config, secret)


@respx.mock
async def test_splunk_posts_event_envelope_with_hec_token(dns):
    route = respx.post(HEC_URL).mock(return_value=hec_response("success"))
    msg = sample_message()
    config = {"url": "https://splunk.example.com:8088", "index": "security", "sourcetype": "sentinelcti:alert"}
    await channels.build_channel("splunk_hec", config, HEC_TOKEN).send(msg)

    request = route.calls.last.request
    assert request.headers["Authorization"] == f"Splunk {HEC_TOKEN}"
    body = json.loads(request.content)
    assert body["event"] == msg.as_payload()
    assert (body["index"], body["sourcetype"]) == ("security", "sentinelcti:alert")
    assert body["time"] == pytest.approx(msg.occurred_at.timestamp())


@respx.mock
async def test_splunk_omits_index_when_not_configured(dns):
    route = respx.post(HEC_URL).mock(return_value=hec_response("success"))
    await channels.build_channel("splunk_hec", {"url": "https://splunk.example.com:8088"}, HEC_TOKEN).send(
        sample_message()
    )
    body = json.loads(route.calls.last.request.content)
    assert "index" not in body and body["sourcetype"] == "sentinelcti:alert"


@respx.mock
@pytest.mark.parametrize(("name", "pattern"), [("invalid_token", "403.*Invalid token"), ("server_busy", "503")])
async def test_splunk_errors_raise_with_the_hec_status(dns, name, pattern):
    respx.post(HEC_URL).mock(return_value=hec_response(name))
    with pytest.raises(DeliveryError, match=pattern) as err:
        await channels.build_channel("splunk_hec", {"url": "https://splunk.example.com:8088"}, HEC_TOKEN).send(
            sample_message()
        )
    assert HEC_TOKEN not in str(err.value)
