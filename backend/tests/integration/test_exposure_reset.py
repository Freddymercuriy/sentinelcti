"""Reset providers (keycloak admin API, signed webhook, manual) and the request/complete reset workflow."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import time
import uuid

import httpx
import pytest
import respx
from sqlalchemy import select

from app.api.errors import ApiError
from app.core import ssrf
from app.exposure import reset
from app.models import AuditLog, Exposure
from app.security.rbac import Principal
from tests.helpers.exposure_factories import (
    load_fixture,
    make_integration_secret,
    monitored_domain,
    seed_catalog,
)
from tests.helpers.factories import make_exposure

SSO = "https://sso.corp.example.com"
REALM_ADMIN = f"{SSO}/admin/realms/corp"
TOKEN_URL = f"{SSO}/realms/corp/protocol/openid-connect/token"
USER_ID = "6f1e2a8c-3b0d-4c55-9f4e-2d7a9c1b5e30"
HOOK_URL = "https://itsm.corp.example.com/hooks/sentinel-reset"
HOOK_KEY = "whsec_5f0c1a7e9b2d4c6f8a0e1b3d5f7a9c1e"
KC_SECRET = "kc-client-secret-8b1f0c2e"
EMAIL = "jane.doe@corp.example.com"
PUBLIC_IP = "93.184.215.14"

ANALYST = Principal.for_user(
    user_id=uuid.uuid4(), subject="analyst-sub", display="analyst@corp.example.com", roles=["analyst"], session_id=None
)


@pytest.fixture
def dns(monkeypatch):
    """Test hostnames resolve to a public address unless a test maps them elsewhere."""
    table: dict[str, list[str]] = {}

    async def resolve(host: str) -> list[str]:
        return table.get(host, [PUBLIC_IP])

    monkeypatch.setattr(ssrf, "system_resolve", resolve)
    return table


async def exposure_in(session, status: str = "triaged", breach_name: str = "Adobe") -> Exposure:
    asset = await monitored_domain(session)
    breaches = {b.name: b for b in await seed_catalog(session)}
    exposure = await make_exposure(session, asset=asset, breach=breaches[breach_name], email=EMAIL, status=status)
    await session.commit()
    return exposure


async def keycloak_integration(session, **config):
    values = {"base_url": SSO, "realm": "corp", "client_id": "sentinel-reset"} | config
    await make_integration_secret(session, "keycloak_admin", KC_SECRET, config=values)
    await session.commit()


async def webhook_integration(session, url: str = HOOK_URL):
    await make_integration_secret(session, "reset_webhook", HOOK_KEY, config={"url": url})
    await session.commit()


async def audit_rows(session, exposure_id) -> list[AuditLog]:
    stmt = select(AuditLog).where(AuditLog.target_type == "exposure", AuditLog.target_id == str(exposure_id))
    return list((await session.execute(stmt.order_by(AuditLog.id))).scalars())


def keycloak_routes(router, users=None):
    routes = {
        "token": router.post(TOKEN_URL).respond(200, json=load_fixture("keycloak_token.json")),
        "users": router.get(f"{REALM_ADMIN}/users").respond(
            200, json=load_fixture("keycloak_users.json") if users is None else users
        ),
        "actions": router.put(f"{REALM_ADMIN}/users/{USER_ID}/execute-actions-email").respond(204),
        "logout": router.post(f"{REALM_ADMIN}/users/{USER_ID}/logout").respond(204),
    }
    return routes


# --------------------------------------------------------------------------- keycloak


async def test_keycloak_sends_update_password_and_ends_sessions(session, dns):
    exposure = await exposure_in(session)
    await keycloak_integration(session)

    with respx.mock(assert_all_called=False) as router:
        routes = keycloak_routes(router)
        await reset.request_reset(session, exposure, provider="keycloak", actor=ANALYST, note="ticket INC1")
        await session.commit()

    form = dict(httpx.QueryParams(routes["token"].calls.last.request.content.decode()))
    assert form == {"grant_type": "client_credentials", "client_id": "sentinel-reset", "client_secret": KC_SECRET}
    token = load_fixture("keycloak_token.json")["access_token"]
    lookup = routes["users"].calls.last.request
    assert dict(lookup.url.params) == {"email": EMAIL, "exact": "true"}
    assert lookup.headers["authorization"] == f"Bearer {token}"
    actions = routes["actions"].calls.last.request
    assert json.loads(actions.content) == ["UPDATE_PASSWORD"]
    assert actions.headers["authorization"] == f"Bearer {token}"
    assert routes["logout"].calls.last.request.headers["authorization"] == f"Bearer {token}"

    stored = await session.get(Exposure, exposure.id, populate_existing=True)
    assert (stored.status, stored.reset_provider, stored.reset_ref) == ("reset_requested", "keycloak", USER_ID)
    assert stored.reset_requested_at is not None
    (row,) = await audit_rows(session, exposure.id)
    assert (row.action, row.outcome) == ("exposure.reset_requested", "success")
    assert row.details == {
        "from": "triaged",
        "to": "reset_requested",
        "note": "ticket INC1",
        "email_masked": "j***@corp.example.com",
        "provider": "keycloak",
        "reset_ref": USER_ID,
    }


async def test_keycloak_user_not_found_leaves_the_exposure_triaged(session, dns):
    exposure = await exposure_in(session)
    await keycloak_integration(session)

    with respx.mock(assert_all_called=False) as router:
        routes = keycloak_routes(router, users=[])
        with pytest.raises(reset.ResetFailed) as caught:
            await reset.request_reset(session, exposure, provider="keycloak", actor=ANALYST)
        await session.commit()

    assert caught.value.code == "user_not_found"
    assert not routes["actions"].called
    stored = await session.get(Exposure, exposure.id, populate_existing=True)
    assert (stored.status, stored.reset_provider, stored.reset_requested_at) == ("triaged", None, None)
    (row,) = await audit_rows(session, exposure.id)
    assert (row.action, row.outcome) == ("exposure.reset_requested", "error")
    assert row.details["error"] == "user_not_found"
    assert EMAIL not in json.dumps(row.details)


async def test_keycloak_only_accepts_an_exact_email_match(session, dns):
    exposure = await exposure_in(session)
    await keycloak_integration(session)
    other = [dict(load_fixture("keycloak_users.json")[0], email="jane.doe.old@corp.example.com")]

    with respx.mock(assert_all_called=False) as router:
        keycloak_routes(router, users=other)
        with pytest.raises(reset.ResetFailed) as caught:
            await reset.request_reset(session, exposure, provider="keycloak", actor=ANALYST)

    assert caught.value.code == "user_not_found"


@pytest.mark.parametrize(
    ("status", "step"),
    [(401, "token"), (403, "users"), (500, "actions"), (404, "logout")],
)
async def test_keycloak_errors_are_provider_errors(session, dns, status, step):
    exposure = await exposure_in(session)
    await keycloak_integration(session)

    with respx.mock(assert_all_called=False) as router:
        routes = keycloak_routes(router)
        routes[step].respond(status, json={"error": "unauthorized_client", "error_description": "nope"})
        with pytest.raises(reset.ResetFailed) as caught:
            await reset.request_reset(session, exposure, provider="keycloak", actor=ANALYST)

    assert caught.value.code == "provider_error"
    assert KC_SECRET not in str(caught.value)
    assert exposure.status == "triaged"


async def test_keycloak_without_integration_is_not_configured(session, dns):
    exposure = await exposure_in(session)

    with respx.mock(assert_all_called=False) as router, pytest.raises(reset.ResetFailed) as caught:
        await reset.request_reset(session, exposure, provider="keycloak", actor=ANALYST)

    assert caught.value.code == "not_configured"
    assert router.calls.call_count == 0


async def test_keycloak_private_host_needs_the_settings_allowlist(session, dns, settings_env):
    exposure = await exposure_in(session)
    await keycloak_integration(session)
    dns["sso.corp.example.com"] = ["10.20.0.15"]

    with respx.mock(assert_all_called=False) as router:
        keycloak_routes(router)
        with pytest.raises(reset.ResetFailed) as caught:
            await reset.request_reset(session, exposure, provider="keycloak", actor=ANALYST)
        assert caught.value.code == "unsafe_destination"
        assert router.calls.call_count == 0

        settings_env(outbound_allow_private_hosts=["sso.corp.example.com"])
        await reset.request_reset(session, exposure, provider="keycloak", actor=ANALYST)

    assert exposure.status == "reset_requested"


# --------------------------------------------------------------------------- webhook


async def test_webhook_posts_a_signed_request_and_keeps_the_ticket_id(session, dns):
    exposure = await exposure_in(session)
    await webhook_integration(session)

    with respx.mock(assert_all_called=False) as router:
        route = router.post(HOOK_URL).respond(200, json=load_fixture("reset_webhook_response.json"))
        before = int(time.time())
        await reset.request_reset(session, exposure, provider="webhook", actor=ANALYST)
        await session.commit()

    request = route.calls.last.request
    body = request.content
    timestamp = request.headers["x-sentinel-timestamp"]
    assert before <= int(timestamp) <= int(time.time())
    expected = hmac.new(HOOK_KEY.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert request.headers["x-sentinel-signature"] == f"sha256={expected}"
    assert request.headers["content-type"] == "application/json"
    payload = json.loads(body)
    assert set(payload) == {"exposure_id", "email", "breach", "requested_by", "requested_at"}
    assert payload["exposure_id"] == str(exposure.id)
    assert payload["email"] == EMAIL
    assert payload["breach"] == "Adobe"
    assert payload["requested_by"] == "analyst@corp.example.com"
    assert dt.datetime.fromisoformat(payload["requested_at"]).tzinfo is not None
    stored = await session.get(Exposure, exposure.id, populate_existing=True)
    assert (stored.status, stored.reset_provider, stored.reset_ref) == ("reset_requested", "webhook", "INC0012345")


async def test_webhook_never_names_a_sensitive_breach(session, dns):
    exposure = await exposure_in(session, breach_name="AshleyMadison")
    await webhook_integration(session)

    with respx.mock(assert_all_called=False) as router:
        route = router.post(HOOK_URL).respond(202)
        await reset.request_reset(session, exposure, provider="webhook", actor=ANALYST)

    assert json.loads(route.calls.last.request.content)["breach"] == "restricted"
    assert exposure.reset_ref is None


@pytest.mark.parametrize("status", [302, 400, 500])
async def test_webhook_requires_a_2xx_and_never_follows_redirects(session, dns, status):
    exposure = await exposure_in(session)
    await webhook_integration(session)

    with respx.mock(assert_all_called=False) as router:
        router.post(HOOK_URL).respond(status, headers={"location": "https://elsewhere.example/"})
        elsewhere = router.route(host="elsewhere.example").respond(200)
        with pytest.raises(reset.ResetFailed) as caught:
            await reset.request_reset(session, exposure, provider="webhook", actor=ANALYST)

    assert caught.value.code == "provider_error"
    assert not elsewhere.called
    assert exposure.status == "triaged"


@pytest.mark.parametrize(
    ("url", "addresses"),
    [
        ("http://itsm.corp.example.com/hooks/reset", [PUBLIC_IP]),
        (HOOK_URL, ["127.0.0.1"]),
        (HOOK_URL, ["169.254.169.254"]),
    ],
    ids=["plain-http", "loopback", "metadata"],
)
async def test_webhook_destination_is_ssrf_checked_at_send_time(session, dns, url, addresses):
    exposure = await exposure_in(session)
    await webhook_integration(session, url=url)
    dns["itsm.corp.example.com"] = addresses

    with respx.mock(assert_all_called=False) as router, pytest.raises(reset.ResetFailed) as caught:
        await reset.request_reset(session, exposure, provider="webhook", actor=ANALYST)

    assert caught.value.code == "unsafe_destination"
    assert router.calls.call_count == 0


# --------------------------------------------------------------------------- manual, state rules, completion


async def test_manual_reset_makes_no_external_call(session, dns):
    exposure = await exposure_in(session)

    with respx.mock(assert_all_called=False) as router:
        await reset.request_reset(session, exposure, provider="manual", actor=ANALYST, note="phoned the user")
        await session.commit()

    assert router.calls.call_count == 0
    stored = await session.get(Exposure, exposure.id, populate_existing=True)
    assert (stored.status, stored.reset_provider, stored.reset_ref) == ("reset_requested", "manual", None)


@pytest.mark.parametrize("status", ["new", "reset_requested", "accepted_risk", "closed"])
async def test_reset_needs_a_triaged_exposure(session, status):
    exposure = await exposure_in(session, status="triaged")
    exposure.status = status
    exposure.accepted_until = dt.datetime.now(dt.UTC) + dt.timedelta(days=5)
    await session.commit()

    with pytest.raises(ApiError) as caught:
        await reset.request_reset(session, exposure, provider="manual", actor=ANALYST)

    assert (caught.value.status_code, caught.value.code) == (409, "invalid_transition")


async def test_complete_reset_records_the_completion(session):
    exposure = await exposure_in(session)
    await reset.request_reset(session, exposure, provider="manual", actor=ANALYST)

    await reset.complete_reset(session, exposure, actor=ANALYST, note="user confirmed")
    await session.commit()

    stored = await session.get(Exposure, exposure.id, populate_existing=True)
    assert stored.status == "reset_completed"
    assert stored.reset_completed_at >= stored.reset_requested_at
    actions = [(r.action, r.details["to"]) for r in await audit_rows(session, exposure.id)]
    assert actions == [("exposure.reset_requested", "reset_requested"), ("exposure.transition", "reset_completed")]


async def test_complete_reset_needs_a_requested_reset(session):
    exposure = await exposure_in(session)

    with pytest.raises(ApiError) as caught:
        await reset.complete_reset(session, exposure, actor=ANALYST)

    assert caught.value.code == "invalid_transition"
