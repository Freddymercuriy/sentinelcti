"""Module 8 stage 4 on the test database: Telegram sources, runs, status, gate, login CLI and secret hygiene.

Nothing here contacts Telegram: t.me/s is served by respx and the Telethon client is faked at the boundary.
"""

import contextlib
import datetime as dt
import json
import logging
import secrets
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select
from telethon import errors
from telethon.tl.functions.auth import CheckPasswordRequest, LogOutRequest, SendCodeRequest, SignInRequest
from telethon.tl.types import Message, PeerChannel, PeerUser, User
from telethon.tl.types.auth import Authorization, SentCode, SentCodeTypeApp

from app import cli
from app.core import crypto, integrations
from app.feeds import runner
from app.feeds.status import is_due
from app.models import AuditLog, EventOutbox, FeedRun, FeedSource, RegionalItem
from app.regional import dictionary
from app.regional import fetch as rf
from app.regional.connectors import telegram_mtproto
from app.regional.egress import MTPROTO_COMMENT, egress_comments, egress_hosts
from app.regional.llm.fake import FakeProvider
from app.regional.pipeline import process as pipeline
from app.regional.telegram import allowlist, login
from app.regional.telegram import client as tg_client
from app.regional.telegram.client import ResolvedChannel, encode_api_credentials, mtproto_slot, record_flood_wait
from app.regional.telegram.errors import TelegramBusy
from tests.helpers.exposure_factories import make_integration_secret
from tests.helpers.regional_factories import make_profile, make_regional_source

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "regional" / "telegram"
NOW = dt.datetime.now(dt.UTC).replace(microsecond=0)
API_HASH = "0123456789abcdef0123456789abcdef"
TELEGRAM = {
    "key": "example_tg",
    "name": "Example channel",
    "connector": "telegram_web",
    "config": {"username": "example_channel"},
    "reliability": "C",
    "source_type": "telegram_channel",
    "legal_ref": "LIA-REG-2026-07",
    "country_focus": ["UZ"],
}
INVITE = {"invite_link": "https://t.me/+AbCdEfGh1234", "invite_approval_ref": "OWNER-TG-2026-01"}


async def public_resolver(host: str) -> list[str]:
    return ["93.184.216.34"]


@pytest.fixture(autouse=True)
def _quiet(monkeypatch, fake_redis):
    async def no_publish(event_type, data):
        return None

    monkeypatch.setattr(runner, "publish_realtime", no_publish)
    monkeypatch.setattr(rf, "RESOLVER", public_resolver)
    monkeypatch.setattr(pipeline, "enqueue_nvd_lookup", lambda ids: None)
    dictionary.invalidate_cache()
    yield
    dictionary.invalidate_cache()


async def audits(session, action):
    return list(
        (await session.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))).scalars()
    )


async def store_login(session, *, api_hash=API_HASH, session_string="1SESSION-STRING", first_name="Reader"):
    await make_integration_secret(session, "telegram_mtproto", encode_api_credentials("12345", api_hash))
    await make_integration_secret(
        session,
        "telegram_session",
        session_string,
        config={"first_name": first_name, "logged_in_at": NOW.isoformat()},
    )
    await session.commit()


def message(message_id, text="Toshkentda fishing hujumi: bank mijozlari nishonda."):
    return Message(
        id=message_id,
        peer_id=PeerChannel(1001),
        date=NOW,
        message=text,
        from_id=PeerUser(987654321),
        post_author="SIGNATURE-MARKER",
    )


class FakeReader:
    def __init__(self, items=(), error: Exception | None = None):
        self.items = list(items)
        self.error = error
        self.closed = False

    async def resolve_channel(self, username):
        if self.error is not None:
            raise self.error
        return ResolvedChannel(username, 1001, 55)

    async def history(self, channel, *, min_id, limit):
        return [m for m in self.items if m.id > min_id]

    async def aclose(self):
        self.closed = True


def use_reader(monkeypatch, reader):
    monkeypatch.setattr(telegram_mtproto, "_default_reader", lambda api, session, **kw: reader)


async def mtproto_source(session, key="tg_mtproto", config=None):
    source = await make_regional_source(
        session, key, connector="telegram_mtproto", config=config or {"username": "example_channel"}
    )
    await make_profile(session, source, source_type="telegram_channel")
    await session.commit()
    return source


# --------------------------------------------------------------------------- sources API


async def test_telegram_sources_default_to_review_and_the_channel_family(make_client, session):
    admin = await make_client("admin")
    resp = await admin.post("/api/v1/regional/sources", json=TELEGRAM | {"config": {"username": "@example_channel"}})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["config"] == {"username": "example_channel"}
    assert body["profile"]["publication_policy"] == "review"
    assert body["profile"]["source_family"] == "telegram:example_channel"
    assert body["connector_available"] is True

    wrong_type = TELEGRAM | {"key": "example_tg2", "source_type": "news"}
    assert (await admin.post("/api/v1/regional/sources", json=wrong_type)).status_code == 422
    enabled = await admin.post("/api/v1/regional/sources/example_tg/enable")
    assert enabled.status_code == 200 and enabled.json()["enabled"] is True


async def test_mtproto_sources_need_the_login_before_enabling(make_client, session):
    admin = await make_client("admin")
    body = TELEGRAM | {"key": "example_mt", "connector": "telegram_mtproto"}
    assert (await admin.post("/api/v1/regional/sources", json=body)).status_code == 201
    resp = await admin.post("/api/v1/regional/sources/example_mt/enable")
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "telegram_not_logged_in"
    resp = await admin.patch("/api/v1/feeds/example_mt", json={"enabled": True})
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "telegram_not_logged_in"

    await make_integration_secret(session, "telegram_mtproto", encode_api_credentials("12345", API_HASH))
    await session.commit()
    resp = await admin.post("/api/v1/regional/sources/example_mt/enable")
    assert resp.status_code == 409  # credentials alone are not a login

    await store_login(session)
    assert (await admin.post("/api/v1/regional/sources/example_mt/enable")).status_code == 200


async def test_invite_links_need_an_audited_owner_approval(make_client, session):
    admin = await make_client("admin")
    analyst = await make_client("analyst")
    body = TELEGRAM | {"key": "example_private", "connector": "telegram_mtproto"}
    no_ref = body | {"config": {"invite_link": INVITE["invite_link"]}}
    resp = await admin.post("/api/v1/regional/sources", json=no_ref)
    assert resp.status_code == 422 and "invite_approval_ref" in resp.json()["error"]["message"]
    assert (await analyst.post("/api/v1/regional/sources", json=body | {"config": INVITE})).status_code == 403

    resp = await admin.post("/api/v1/regional/sources", json=body | {"config": INVITE})
    assert resp.status_code == 201, resp.text
    [entry] = await audits(session, "regional.source.create")
    assert entry.details["invite_approval_ref"] == "OWNER-TG-2026-01"

    changed = INVITE | {"invite_approval_ref": "OWNER-TG-2026-02"}
    resp = await admin.patch("/api/v1/regional/sources/example_private", json={"config": changed})
    assert resp.status_code == 200
    [update] = await audits(session, "regional.source.update")
    assert update.details["changes"]["config"]["to"]["invite_approval_ref"] == "OWNER-TG-2026-02"


# --------------------------------------------------------------------------- runs


async def test_a_web_run_stores_minimal_masked_items_and_moves_the_cursor(session):
    source = await make_regional_source(
        session, "tg_web", connector="telegram_web", config={"username": "example_channel"}
    )
    await make_profile(session, source, source_type="telegram_channel")
    await session.commit()
    source_id = source.id
    with respx.mock:
        respx.get("https://t.me/robots.txt").respond(404)
        respx.get("https://t.me/s/example_channel").mock(
            side_effect=lambda request: httpx.Response(
                200,
                content=(FIXTURES / "tme_s_page1.html").read_bytes()
                if "before" not in request.url.params
                else b"<html></html>",
            )
        )
        outcome = await runner.run_feed("tg_web", now=NOW)

    assert outcome.status == "success" and outcome.created == 2
    session.expire_all()
    rows = list((await session.execute(select(RegionalItem).order_by(RegionalItem.external_id))).scalars())
    assert [r.canonical_url for r in rows] == ["https://t.me/example_channel/101", "https://t.me/example_channel/102"]
    assert [r.has_media for r in rows] == [False, True] and all(r.media_sha256 == [] for r in rows)
    assert all("MARKER" not in f"{r.title} {r.snippet}" for r in rows)
    source = await session.get(FeedSource, source_id)
    assert source.cursor == {"min_id": 103}


async def test_an_mtproto_run_reads_above_min_id_and_never_stores_authors(session, monkeypatch):
    await store_login(session)
    source = await mtproto_source(session)
    source.cursor = {"min_id": 10}
    await session.commit()
    source_id = source.id
    use_reader(monkeypatch, FakeReader([message(10), message(11), message(12)]))

    outcome = await runner.run_feed("tg_mtproto", now=NOW)

    assert outcome.status == "success" and outcome.created == 2
    session.expire_all()
    rows = list((await session.execute(select(RegionalItem))).scalars())
    assert sorted(r.external_id for r in rows) == ["example_channel/11", "example_channel/12"]
    for row in rows:
        stored = json.dumps({c.name: str(getattr(row, c.name)) for c in RegionalItem.__table__.columns})
        assert "987654321" not in stored and "SIGNATURE-MARKER" not in stored
    assert (await session.get(FeedSource, source_id)).cursor == {"min_id": 12}


async def test_a_missing_session_fails_the_run_cleanly(session, monkeypatch):
    await make_integration_secret(session, "telegram_mtproto", encode_api_credentials("12345", API_HASH))
    await mtproto_source(session)
    reader = FakeReader([message(1)])
    use_reader(monkeypatch, reader)

    outcome = await runner.run_feed("tg_mtproto", now=NOW)

    assert outcome.status == "failed" and "telegram_not_logged_in" in outcome.error
    assert not reader.closed  # no client was even built


async def test_an_invite_link_source_fails_with_invite_join_not_implemented(session, monkeypatch):
    await store_login(session)
    await mtproto_source(session, "tg_private", config=INVITE)
    reader = FakeReader([message(1)])
    use_reader(monkeypatch, reader)

    outcome = await runner.run_feed("tg_private", now=NOW)

    assert outcome.status == "failed" and "invite_join_not_implemented" in outcome.error
    assert not reader.closed


async def test_a_long_flood_wait_pauses_the_source_until_the_wait_is_over(session, monkeypatch, fake_redis):
    await store_login(session)
    source_id = (await mtproto_source(session)).id

    class FloodingClient:
        def is_connected(self):
            return True

        async def __call__(self, request):
            raise errors.FloodWaitError(request=None, capture=3600)

        async def disconnect(self):
            return None

    monkeypatch.setattr(
        telegram_mtproto, "_default_reader", lambda api, s, **kw: tg_client.TelethonReader(FloodingClient(), **kw)
    )
    outcome = await runner.run_feed("tg_mtproto", now=NOW)

    assert outcome.status == "failed" and "telegram_flood_wait" in outcome.error
    session.expire_all()
    source = await session.get(FeedSource, source_id)
    assert source.next_run_at == NOW + dt.timedelta(seconds=3600)
    assert not is_due(source, NOW + dt.timedelta(seconds=3599))
    assert is_due(source, NOW + dt.timedelta(seconds=3600))
    assert (await tg_client.last_flood_wait())["seconds"] == 3600

    use_reader(monkeypatch, FakeReader([message(5)]))
    outcome = await runner.run_feed("tg_mtproto", now=NOW + dt.timedelta(hours=2))
    assert outcome.status == "success"
    session.expire_all()
    assert (await session.get(FeedSource, source_id)).next_run_at is None


async def test_only_one_mtproto_client_at_a_time():
    async with mtproto_slot():
        with pytest.raises(TelegramBusy):
            async with mtproto_slot(wait=0):
                pass
    async with mtproto_slot(wait=0):
        pass


# --------------------------------------------------------------------------- the Telegram gate, end to end


async def test_telegram_items_are_classified_by_rules_and_never_reach_the_llm(session, monkeypatch):
    from app.models import RegionalSettings

    await store_login(session)
    await mtproto_source(session)
    row = await session.get(RegionalSettings, 1)
    row.llm = {**(row.llm or {}), "enabled": True, "telegram_content_allowed": False}
    await session.commit()
    use_reader(monkeypatch, FakeReader([message(1, "Toshkentda fishing hujumi: bank mijozlari nishonda.")]))
    outcome = await runner.run_feed("tg_mtproto", now=NOW)
    assert outcome.created == 1
    [item] = list((await session.execute(select(RegionalItem))).scalars())
    provider = FakeProvider()

    await pipeline.process_items([item.id], provider=provider, now=NOW, lock_wait=0)

    assert provider.calls == []
    item = await session.get(RegionalItem, item.id, populate_existing=True)
    assert item.classifier == "rules" and item.classify_note == "telegram_gate"


# --------------------------------------------------------------------------- status, items, egress


async def test_telegram_status_reports_state_without_secrets(make_client, session, fake_redis):
    admin = await make_client("admin")
    analyst = await make_client("analyst")
    assert (await analyst.get("/api/v1/regional/telegram/status")).status_code == 403

    empty = (await admin.get("/api/v1/regional/telegram/status")).json()
    assert empty["api_credentials_present"] is False and empty["session_present"] is False
    assert empty["account_first_name"] is None and empty["last_flood_wait"] is None

    await store_login(session, session_string="1SESSION-STATUS-SECRET")
    await mtproto_source(session)
    await record_flood_wait(42, "tg_mtproto")
    resp = await admin.get("/api/v1/regional/telegram/status")
    body = resp.json()
    assert body["api_credentials_present"] and body["session_present"]
    assert body["account_first_name"] == "Reader" and body["mtproto_sources_enabled"] == 1
    assert body["last_flood_wait"]["seconds"] == 42 and body["last_flood_wait"]["source_key"] == "tg_mtproto"
    assert API_HASH not in resp.text and "SESSION-STATUS-SECRET" not in resp.text


async def test_items_and_incidents_carry_the_connector_and_the_telegram_flag(make_client, session, monkeypatch):
    await store_login(session)
    await mtproto_source(session)
    use_reader(monkeypatch, FakeReader([message(1)]))
    await runner.run_feed("tg_mtproto", now=NOW)
    [item] = list((await session.execute(select(RegionalItem))).scalars())
    await pipeline.process_items([item.id], provider=None, now=NOW, lock_wait=0)

    viewer = await make_client("viewer")
    [listed] = (await viewer.get("/api/v1/regional/items")).json()["items"]
    assert listed["connector"] == "telegram_mtproto" and listed["canonical_url"] == "https://t.me/example_channel/1"
    incidents = (await viewer.get("/api/v1/regional/incidents")).json()["items"]
    assert [i["telegram"] for i in incidents] == [True]
    detail = (await viewer.get(f"/api/v1/regional/incidents/{incidents[0]['id']}")).json()
    assert detail["telegram"] is True and detail["items"][0]["connector"] == "telegram_mtproto"


async def test_egress_lists_t_me_and_explains_mtproto(session):
    await make_regional_source(session, "tg_web", connector="telegram_web", config={"username": "example_channel"})
    await session.commit()
    assert "t.me" in await egress_hosts(session)
    assert await egress_comments(session) == []
    await mtproto_source(session)
    assert await egress_comments(session) == [MTPROTO_COMMENT]
    assert "t.me" in await egress_hosts(session)


# --------------------------------------------------------------------------- load-secrets and the login CLI


async def test_load_secrets_stores_the_api_credentials_as_one_encrypted_secret(session):
    result = await cli.load_secrets({"TELEGRAM_API_ID": "12345", "TELEGRAM_API_HASH": API_HASH})
    assert result["telegram_mtproto"] == "set"
    integ = await integrations.get_integration(session, "telegram_mtproto")
    assert integ.kind == "telegram_mtproto" and API_HASH not in integ.secret_ciphertext and integ.config == {}
    assert json.loads(await integrations.get_secret(session, "telegram_mtproto")) == {
        "api_hash": API_HASH,
        "api_id": 12345,
    }
    assert (await cli.load_secrets({"TELEGRAM_API_ID": "12345"}))["telegram_mtproto"] == "error:incomplete"
    bad = {"TELEGRAM_API_ID": "x1", "TELEGRAM_API_HASH": API_HASH}
    assert (await cli.load_secrets(bad))["telegram_mtproto"] == "error:invalid_value"
    assert (await cli.load_secrets({}))["telegram_mtproto"] == "skipped"
    assert API_HASH not in str([e.details for e in await audits(session, "integration.update")])


class FakeLoginClient:
    """Telethon at the boundary for the login command; checks the login allowlist like the real client."""

    def __init__(self, *, needs_password=False, fail_logout=False, session_string="1FAKE-SESSION"):
        self.needs_password = needs_password
        self.fail_logout = fail_logout
        self.requests: list[Any] = []
        self.connected = False
        self.session = type("S", (), {"save": lambda _self: session_string})()

    async def connect(self):
        self.connected = True

    async def disconnect(self):
        self.connected = False

    async def __call__(self, request):
        allowlist.check_request(request, "login")
        self.requests.append(request)
        if isinstance(request, SendCodeRequest):
            return SentCode(type=SentCodeTypeApp(length=5), phone_code_hash="hash-1")
        if isinstance(request, SignInRequest):
            if self.needs_password:
                raise errors.SessionPasswordNeededError(request=None)
            return Authorization(user=User(id=1, first_name="Reader"))
        if isinstance(request, CheckPasswordRequest):
            return Authorization(user=User(id=1, first_name="Reader"))
        if isinstance(request, LogOutRequest):
            if self.fail_logout:
                raise ConnectionError("network unreachable")
            return True
        if type(request).__name__ == "GetUsersRequest":
            return [User(id=1, first_name="Reader")]
        if type(request).__name__ == "GetPasswordRequest":
            return "password-info"
        raise AssertionError(type(request).__name__)


@contextlib.asynccontextmanager
async def no_lock():
    yield


async def test_login_stores_only_the_encrypted_session_and_prints_no_secret(session, monkeypatch):
    await make_integration_secret(session, "telegram_mtproto", encode_api_credentials("12345", API_HASH))
    await session.commit()
    phone, code, password = "+998901234567", "54321", "two-step-secret"
    answers = iter([phone, code, password])
    prompts: list[str] = []
    printed: list[str] = []
    errors_out: list[str] = []
    fake = FakeLoginClient(needs_password=True, session_string="1SESSION-AFTER-LOGIN")
    monkeypatch.setattr(login, "compute_check", lambda current, pwd: "srp-check")

    def prompt(text):
        prompts.append(text)
        return next(answers)

    code_rc = await login.login(
        prompt=prompt, out=printed.append, err=errors_out.append, client_factory=lambda s, api: fake, slot=no_lock
    )

    assert code_rc == 0, errors_out
    assert printed == ["logged in as Reader (session stored)"] and errors_out == []
    assert len(prompts) == 3
    assert [type(r).__name__ for r in fake.requests] == [
        "SendCodeRequest",
        "SignInRequest",
        "GetPasswordRequest",
        "CheckPasswordRequest",
        "GetUsersRequest",
    ]
    integ = await integrations.get_integration(session, "telegram_session")
    assert "SESSION-AFTER-LOGIN" not in integ.secret_ciphertext
    assert await integrations.get_secret(session, "telegram_session") == "1SESSION-AFTER-LOGIN"
    assert integ.config["first_name"] == "Reader" and set(integ.config) == {"first_name", "logged_in_at"}
    [entry] = await audits(session, "telegram.login")
    for secret in (phone, "998901234567", code, password, "SESSION-AFTER-LOGIN", API_HASH):
        assert secret not in json.dumps(entry.details) and secret not in " ".join(printed + prompts)


async def test_login_without_api_credentials_explains_what_to_do(session):
    errors_out: list[str] = []
    rc = await login.login(prompt=lambda t: "x", out=lambda m: None, err=errors_out.append, slot=no_lock)
    assert rc == 2 and "make load-secrets" in errors_out[0]


async def test_logout_logs_out_on_telegram_and_deletes_the_session(session):
    await store_login(session)
    printed: list[str] = []
    fake = FakeLoginClient()
    rc = await login.logout(out=printed.append, err=printed.append, client_factory=lambda s, api: fake, slot=no_lock)
    assert rc == 0 and printed == ["logged out (session deleted)"]
    assert [type(r).__name__ for r in fake.requests] == ["LogOutRequest"]
    session.expire_all()
    assert await integrations.get_integration(session, "telegram_session") is None
    [entry] = await audits(session, "telegram.logout")
    assert entry.details == {"remote_logout": True, "session_deleted": True}


async def test_logout_deletes_the_session_even_when_telegram_is_unreachable(session):
    await store_login(session, session_string="1SESSION-UNREACHABLE")
    out: list[str] = []
    fake = FakeLoginClient(fail_logout=True)
    rc = await login.logout(out=out.append, err=out.append, client_factory=lambda s, api: fake, slot=no_lock)
    assert rc == 1 and "Settings > Devices" in " ".join(out)
    assert "SESSION-UNREACHABLE" not in " ".join(out)
    session.expire_all()
    assert await integrations.get_integration(session, "telegram_session") is None


async def make_unreadable(session, name):
    """What a restart of the dev stack's in-memory Vault does to a stored secret: it can no longer be decrypted."""
    integ = await integrations.get_integration(session, name)
    integ.secret_ciphertext = await crypto.encrypt_secret("old-value", context="another-key")
    await session.commit()


async def test_login_with_unreadable_api_credentials_says_to_load_secrets_again(session):
    await store_login(session)
    await make_unreadable(session, "telegram_mtproto")
    errors_out: list[str] = []

    def never(*args, **kwargs):
        raise AssertionError("no Telegram client without readable credentials")

    rc = await login.login(prompt=never, out=lambda m: None, err=errors_out.append, client_factory=never, slot=no_lock)
    assert rc == 2 and "make load-secrets" in errors_out[0] and "decrypted" in errors_out[0]


async def test_logout_deletes_a_session_that_can_no_longer_be_decrypted(session):
    await store_login(session, session_string="1SESSION-BEFORE-RESTART")
    await make_unreadable(session, "telegram_session")
    out: list[str] = []

    def never(*args, **kwargs):
        raise AssertionError("an unreadable session cannot log out on Telegram")

    rc = await login.logout(out=out.append, err=out.append, client_factory=never, slot=no_lock)
    assert rc == 1 and "Settings > Devices" in " ".join(out) and "decrypted" in " ".join(out)
    session.expire_all()
    assert await integrations.get_integration(session, "telegram_session") is None
    [entry] = await audits(session, "telegram.logout")
    assert entry.details == {"remote_logout": False, "session_deleted": True}


async def test_logout_with_unreadable_api_credentials_still_deletes_the_session(session):
    await store_login(session, session_string="1SESSION-KEPT-READABLE")
    await make_unreadable(session, "telegram_mtproto")
    out: list[str] = []
    rc = await login.logout(
        out=out.append, err=out.append, client_factory=lambda s, api: FakeLoginClient(), slot=no_lock
    )
    assert rc == 1 and "Settings > Devices" in " ".join(out)
    assert "SESSION-KEPT-READABLE" not in " ".join(out)
    session.expire_all()
    assert await integrations.get_integration(session, "telegram_session") is None


# --------------------------------------------------------------------------- secret hygiene


async def test_random_secrets_never_leak_into_logs_errors_audit_or_responses(make_client, session, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    api_hash = secrets.token_hex(16)
    session_string = "1" + secrets.token_urlsafe(48)
    phone = "+99890" + "".join(secrets.choice("0123456789") for _ in range(7))
    code = "".join(secrets.choice("0123456789") for _ in range(5))
    leaks = (api_hash, session_string, phone, phone.lstrip("+"), code)

    # 1. login: Telethon fails with an error that quotes the phone, the code and the api_hash
    await make_integration_secret(session, "telegram_mtproto", encode_api_credentials("12345", api_hash))
    await session.commit()

    class LeakyLogin(FakeLoginClient):
        async def __call__(self, request):
            if isinstance(request, SignInRequest):
                raise RuntimeError(f"rejected {phone} with {code} for {api_hash}")
            return await super().__call__(request)

    answers = iter([phone, code])
    printed: list[str] = []
    rc = await login.login(
        prompt=lambda text: next(answers),
        out=printed.append,
        err=printed.append,
        client_factory=lambda s, api: LeakyLogin(),
        slot=no_lock,
    )
    assert rc == 1 and printed and "[REDACTED]" in printed[0]

    # 2. a run whose Telethon error quotes the session string and the api_hash
    await store_login(session, api_hash=api_hash, session_string=session_string)
    await mtproto_source(session)
    use_reader(monkeypatch, FakeReader(error=RuntimeError(f"bad key {session_string} / {api_hash}")))
    outcome = await runner.run_feed("tg_mtproto", now=NOW)
    assert outcome.status == "failed" and "[REDACTED]" in outcome.error

    admin = await make_client("admin")
    responses = [
        (await admin.get("/api/v1/regional/telegram/status")).text,
        (await admin.get("/api/v1/regional/sources")).text,
        (await admin.get("/api/v1/feeds/tg_mtproto/runs")).text,
        (await admin.get("/api/v1/integrations")).text,
        (await admin.get("/api/v1/audit")).text,
    ]
    runs = [r.error for r in (await session.execute(select(FeedRun))).scalars()]
    events = [json.dumps(e.payload) for e in (await session.execute(select(EventOutbox))).scalars()]
    audit_rows = [json.dumps(e.details) for e in (await session.execute(select(AuditLog))).scalars()]
    everything = "\n".join([*printed, outcome.error or "", *responses, *map(str, runs), *events, *audit_rows])
    everything += "\n".join(r.getMessage() + str(r.__dict__) for r in caplog.records)
    for value in leaks:
        assert value not in everything
