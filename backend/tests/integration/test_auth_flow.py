import time
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest
import time_machine
from sqlalchemy import select

from app.models import AuditLog, User
from tests.helpers.oidc import FakeIdP


@pytest.fixture
def idp(respx_mock):
    from app.security.oidc import reset_oidc_client

    reset_oidc_client()
    fake = FakeIdP()
    fake.mock_metadata(respx_mock)
    yield fake
    reset_oidc_client()


async def start_login(client, return_to="/alerts"):
    r = await client.get("/api/auth/login", params={"return_to": return_to})
    assert r.status_code == 302, r.text
    return r, {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}


def mock_tokens(respx_mock, idp, *, nonce, **claims):
    id_token = idp.mint(idp.claims(nonce=nonce, **claims))
    respx_mock.post(idp.discovery["token_endpoint"]).respond(
        json={"id_token": id_token, "access_token": "at", "token_type": "Bearer", "expires_in": 300}
    )
    return id_token


async def complete_login(client, respx_mock, idp, *, return_to="/alerts", **claims):
    _, q = await start_login(client, return_to)
    mock_tokens(respx_mock, idp, nonce=q["nonce"], **claims)
    r = await client.get("/api/auth/callback", params={"code": "auth-code", "state": q["state"]})
    return q, r


def session_cookie(response) -> str | None:
    for header in response.headers.get_list("set-cookie"):
        if header.startswith("sentinel_session=") and not header.startswith("sentinel_session=;"):
            return header.split(";", 1)[0].split("=", 1)[1].strip('"')
    return None


async def audit_rows(session, action):
    return (
        (await session.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))).scalars().all()
    )


async def test_login_redirects_to_idp_with_pkce_state_and_nonce(client, idp):
    r, q = await start_login(client)
    assert r.headers["location"].startswith(idp.discovery["authorization_endpoint"])
    assert q["client_id"] == "sentinel-web"
    assert q["redirect_uri"] == "http://testserver/api/auth/callback"
    assert q["code_challenge_method"] == "S256"
    assert len(q["state"]) >= 32 and len(q["nonce"]) >= 32
    assert session_cookie(r) is None


async def test_successful_login_creates_session_user_and_audit_entry(client, respx_mock, idp, session):
    _, r = await complete_login(client, respx_mock, idp)
    assert r.status_code == 302
    assert r.headers["location"] == "/alerts"
    raw = next(h for h in r.headers.get_list("set-cookie") if h.startswith("sentinel_session="))
    assert "HttpOnly" in raw and "samesite=lax" in raw.lower() and "Path=/" in raw
    sid = session_cookie(r)

    user = (await session.execute(select(User))).scalar_one()
    assert (user.subject, user.email, user.roles) == ("user-1", "alice@example.com", ["analyst"])
    entries = await audit_rows(session, "auth.login")
    assert [e.outcome for e in entries] == ["success"]
    assert entries[0].actor_id == str(user.id)

    me = await client.get("/api/auth/me", headers={"Cookie": f"sentinel_session={sid}"})
    assert me.status_code == 200
    body = me.json()
    assert body["roles"] == ["analyst"]
    assert "alerts:write" in body["permissions"] and "audit:read" not in body["permissions"]
    assert body["user"]["display_name"] == "Alice Analyst"
    assert len(body["csrf_token"]) >= 32


@pytest.mark.parametrize(
    "target", ["https://evil.example/x", "//evil.example/x", "/\\evil.example", "javascript:alert(1)"]
)
async def test_return_to_cannot_redirect_off_site(client, respx_mock, idp, target):
    _, r = await complete_login(client, respx_mock, idp, return_to=target)
    assert r.headers["location"] == "/"


async def test_unknown_state_is_rejected_and_audited(client, idp, session):
    r = await client.get("/api/auth/callback", params={"code": "x", "state": "bogus"})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_state"
    assert [e.outcome for e in await audit_rows(session, "auth.login")] == ["denied"]


async def test_state_is_single_use(client, respx_mock, idp):
    q, r = await complete_login(client, respx_mock, idp)
    assert r.status_code == 302
    replay = await client.get("/api/auth/callback", params={"code": "auth-code", "state": q["state"]})
    assert replay.status_code == 400


async def test_login_without_mfa_is_denied(client, respx_mock, idp, session):
    _, r = await complete_login(client, respx_mock, idp, amr=["pwd"])
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "mfa_required"
    assert session_cookie(r) is None
    entries = await audit_rows(session, "auth.login")
    assert [(e.outcome, e.details.get("reason")) for e in entries] == [("denied", "mfa_required")]


async def test_mfa_can_be_satisfied_by_acr(client, respx_mock, idp, settings_env):
    settings_env(mfa_acr_values=["gold"])
    _, r = await complete_login(client, respx_mock, idp, amr=None, acr="gold")
    assert r.status_code == 302


async def test_login_without_sentinel_role_is_denied(client, respx_mock, idp):
    _, r = await complete_login(client, respx_mock, idp, realm_access={"roles": ["offline_access"]})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "no_role"


async def test_human_login_never_receives_the_service_role(client, respx_mock, idp, session):
    _, r = await complete_login(
        client, respx_mock, idp, realm_access={"roles": ["sentinel-service-reader", "sentinel-viewer"]}
    )
    assert r.status_code == 302
    user = (await session.execute(select(User))).scalar_one()
    assert user.roles == ["viewer"]


async def test_bad_nonce_or_signature_is_rejected(client, respx_mock, idp):
    _, q = await start_login(client)
    mock_tokens(respx_mock, idp, nonce="not-the-nonce")
    r = await client.get("/api/auth/callback", params={"code": "c", "state": q["state"]})
    assert r.status_code == 401


async def test_idp_error_response_is_handled(client, idp):
    _, q = await start_login(client)
    r = await client.get("/api/auth/callback", params={"error": "access_denied", "state": q["state"]})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "login_failed"


async def test_disabled_user_cannot_log_in(client, respx_mock, idp, session):
    session.add(User(issuer=idp.issuer, subject="user-1", roles=["analyst"], is_active=False))
    await session.commit()
    _, r = await complete_login(client, respx_mock, idp)
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "account_disabled"


async def test_me_requires_authentication(client):
    r = await client.get("/api/auth/me")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"


async def test_logout_requires_csrf_and_ends_session(client, respx_mock, idp, session):
    _, r = await complete_login(client, respx_mock, idp)
    cookie = {"Cookie": f"sentinel_session={session_cookie(r)}"}
    csrf = (await client.get("/api/auth/me", headers=cookie)).json()["csrf_token"]

    denied = await client.post("/api/auth/logout", headers=cookie)
    assert denied.status_code == 403

    ok = await client.post("/api/auth/logout", headers={**cookie, "X-CSRF-Token": csrf, "Origin": "http://testserver"})
    assert ok.status_code == 200
    assert "id_token_hint=" in ok.json()["logout_url"]
    assert (await client.get("/api/auth/me", headers=cookie)).status_code == 401
    assert [e.outcome for e in await audit_rows(session, "auth.logout")] == ["success"]


async def test_session_expires_after_idle_timeout(client, respx_mock, idp):
    _, r = await complete_login(client, respx_mock, idp)
    cookie = {"Cookie": f"sentinel_session={session_cookie(r)}"}
    with time_machine.travel(time.time() + 31 * 60, tick=False):
        assert (await client.get("/api/auth/me", headers=cookie)).status_code == 401


async def test_session_has_an_absolute_lifetime(client, respx_mock, idp):
    _, r = await complete_login(client, respx_mock, idp)
    cookie = {"Cookie": f"sentinel_session={session_cookie(r)}"}
    start = time.time()
    for step in range(1, 24):  # activity every 20 min keeps the idle timer alive (up to 7h40m)...
        with time_machine.travel(start + step * 20 * 60, tick=False):
            assert (await client.get("/api/auth/me", headers=cookie)).status_code == 200, step
    with time_machine.travel(start + 8 * 3600 + 60, tick=False):  # ...but never past 8 hours
        assert (await client.get("/api/auth/me", headers=cookie)).status_code == 401


async def test_raw_session_ids_are_not_stored_in_redis(client, respx_mock, idp, fake_redis):
    _, r = await complete_login(client, respx_mock, idp)
    sid = session_cookie(r)
    keys = [k.decode() for k in await fake_redis.keys("*")]
    assert keys
    assert not any(sid in k for k in keys)
    for k in keys:
        if k.startswith("sess:"):
            assert sid not in (await fake_redis.get(k)).decode()


async def test_session_user_id_is_a_uuid(make_client):
    c = await make_client("viewer")
    me = (await c.get("/api/auth/me")).json()
    assert uuid.UUID(me["user"]["id"])
