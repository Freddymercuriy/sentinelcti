import base64
import hashlib
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from app.config import get_settings
from app.security.oidc import OIDCClient, OIDCError, extract_roles, mfa_satisfied, new_pkce
from app.security.rbac import Role
from tests.helpers.oidc import CLIENT_ID, ISSUER, FakeIdP, new_rsa_key


@pytest.fixture
def idp(respx_mock):
    fake = FakeIdP()
    fake.mock_metadata(respx_mock)
    return fake


@pytest.fixture
def oidc():
    return OIDCClient(get_settings(), jwks_min_refresh_seconds=0)


def test_pkce_challenge_is_s256_of_verifier():
    p = new_pkce()
    assert 43 <= len(p.verifier) <= 128
    expected = base64.urlsafe_b64encode(hashlib.sha256(p.verifier.encode()).digest()).rstrip(b"=").decode()
    assert p.challenge == expected


async def test_authorization_url_carries_pkce_state_and_nonce(idp, oidc):
    url = await oidc.authorization_url(state="st", nonce="nn", code_challenge="cc", redirect_uri="http://testserver/cb")
    parts = urlsplit(url)
    q = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert url.startswith(idp.discovery["authorization_endpoint"])
    assert q["response_type"] == "code"
    assert q["client_id"] == CLIENT_ID
    assert q["redirect_uri"] == "http://testserver/cb"
    assert q["state"] == "st" and q["nonce"] == "nn"
    assert q["code_challenge"] == "cc" and q["code_challenge_method"] == "S256"
    assert "openid" in q["scope"].split()


async def test_discovery_with_mismatched_issuer_is_rejected(respx_mock, oidc):
    respx_mock.get(f"{ISSUER}/.well-known/openid-configuration").respond(
        json={**FakeIdP().discovery, "issuer": "https://evil.test/realms/sentinel"}
    )
    with pytest.raises(OIDCError, match="issuer"):
        await oidc.metadata()


async def test_backchannel_endpoints_are_rewritten(respx_mock, settings_env):
    s = settings_env(
        oidc_backchannel_base_url="http://keycloak:8080/realms/sentinel",
        oidc_discovery_url="http://keycloak:8080/realms/sentinel/.well-known/openid-configuration",
    )
    respx_mock.get("http://keycloak:8080/realms/sentinel/.well-known/openid-configuration").respond(
        json=FakeIdP().discovery
    )
    md = await OIDCClient(s).metadata()
    assert md["token_endpoint"].startswith("http://keycloak:8080/realms/sentinel/")
    assert md["jwks_uri"].startswith("http://keycloak:8080/realms/sentinel/")
    assert md["authorization_endpoint"].startswith(ISSUER)  # browser-facing stays public


async def test_valid_id_token_is_accepted(idp, oidc):
    token = idp.mint(idp.claims(nonce="n-123"))
    claims = await oidc.validate_id_token(token, nonce="n-123")
    assert claims["sub"] == "user-1"


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://evil.test/realms/sentinel"},
        {"aud": "another-client"},
        {"exp": int(time.time()) - 3600},
        {"exp": None},
        {"sub": None},
        {"nonce": "different"},
        {"aud": [CLIENT_ID, "other"], "azp": "other"},
    ],
)
async def test_invalid_id_tokens_are_rejected(idp, oidc, overrides):
    token = idp.mint(idp.claims(**{"nonce": "n-1", **overrides}))
    with pytest.raises(OIDCError):
        await oidc.validate_id_token(token, nonce="n-1")


async def test_unsigned_token_is_rejected(idp, oidc):
    with pytest.raises(OIDCError):
        await oidc.validate_id_token(idp.mint_unsigned(idp.claims()), nonce="nonce-1")


async def test_algorithm_confusion_is_rejected(idp, oidc):
    with pytest.raises(OIDCError):
        await oidc.validate_id_token(idp.mint_hs256_with_public_key(idp.claims()), nonce="nonce-1")


async def test_token_signed_by_unknown_key_is_rejected(idp, oidc):
    token = idp.mint(idp.claims(), key=new_rsa_key())
    with pytest.raises(OIDCError):
        await oidc.validate_id_token(token, nonce="nonce-1")


async def test_jwks_is_refetched_for_a_rotated_key(respx_mock, oidc):
    fake = FakeIdP()
    respx_mock.get(f"{ISSUER}/.well-known/openid-configuration").respond(json=fake.discovery)
    fake.keys["k2"] = new_rsa_key()
    jwks_route = respx_mock.get(fake.discovery["jwks_uri"])
    jwks_route.side_effect = [
        __import__("httpx").Response(200, json=fake.jwks(kids=["k1"])),
        __import__("httpx").Response(200, json=fake.jwks()),
    ]
    await oidc.validate_id_token(fake.mint(fake.claims()), nonce="nonce-1")  # loads k1
    claims = await oidc.validate_id_token(fake.mint(fake.claims(), kid="k2"), nonce="nonce-1")
    assert claims["sub"] == "user-1"
    assert jwks_route.call_count == 2


async def test_exchange_code_sends_verifier_and_client_auth(idp, oidc, respx_mock):
    route = respx_mock.post(idp.discovery["token_endpoint"]).respond(json={"id_token": "x", "access_token": "y"})
    out = await oidc.exchange_code(code="the-code", code_verifier="v" * 43, redirect_uri="http://testserver/cb")
    assert out["id_token"] == "x"
    req = route.calls.last.request
    form = parse_qs(req.content.decode())
    assert form["grant_type"] == ["authorization_code"]
    assert form["code"] == ["the-code"]
    assert form["code_verifier"] == ["v" * 43]
    assert form["redirect_uri"] == ["http://testserver/cb"]
    expected_basic = base64.b64encode(f"{CLIENT_ID}:test-client-secret".encode()).decode()
    assert req.headers["Authorization"] == f"Basic {expected_basic}"


async def test_exchange_code_error_is_reported(idp, oidc, respx_mock):
    respx_mock.post(idp.discovery["token_endpoint"]).respond(400, json={"error": "invalid_grant"})
    with pytest.raises(OIDCError, match="invalid_grant"):
        await oidc.exchange_code(code="bad", code_verifier="v" * 43, redirect_uri="http://testserver/cb")


async def test_service_access_token_is_validated(idp, oidc):
    token = idp.mint(
        idp.claims(
            aud="sentinel-api", azp="siem-connector", nonce=None, realm_access={"roles": ["sentinel-service-reader"]}
        )
    )
    claims = await oidc.validate_access_token(token)
    assert claims["azp"] == "siem-connector"


async def test_access_token_from_unregistered_client_is_rejected(idp, oidc):
    token = idp.mint(idp.claims(aud="sentinel-api", azp="random-client", nonce=None))
    with pytest.raises(OIDCError, match="client"):
        await oidc.validate_access_token(token)


async def test_end_session_url(idp, oidc):
    url = await oidc.end_session_url(id_token_hint="tok", post_logout_redirect_uri="http://testserver/")
    q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert url.startswith(idp.discovery["end_session_endpoint"])
    assert q == {"id_token_hint": "tok", "post_logout_redirect_uri": "http://testserver/", "client_id": CLIENT_ID}


def test_extract_roles_maps_nested_claim():
    role_map = {"sentinel-admin": "admin", "sentinel-viewer": "viewer"}
    claims = {"realm_access": {"roles": ["sentinel-admin", "offline_access", "sentinel-viewer"]}}
    assert extract_roles(claims, "realm_access.roles", role_map) == {Role.admin, Role.viewer}


def test_extract_roles_from_flat_claim_and_missing_claim():
    role_map = {"SentinelAnalyst": "analyst"}
    assert extract_roles({"roles": ["SentinelAnalyst"]}, "roles", role_map) == {Role.analyst}
    assert extract_roles({}, "roles", role_map) == set()
    assert extract_roles({"roles": "SentinelAnalyst"}, "roles", role_map) == {Role.analyst}


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"amr": ["pwd", "otp"]}, True),
        ({"amr": ["pwd", "mfa"]}, True),
        ({"amr": ["hwk"]}, True),
        ({"amr": ["pwd"]}, False),
        ({}, False),
        ({"acr": "gold"}, True),
        ({"acr": "1"}, False),
    ],
)
def test_mfa_satisfied(claims, expected):
    assert mfa_satisfied(claims, amr_values=["mfa", "otp", "hwk", "swk"], acr_values=["gold"]) is expected
