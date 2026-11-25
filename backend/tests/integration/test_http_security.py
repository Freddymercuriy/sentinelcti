import httpx
import pytest
from fastapi import APIRouter, Depends

from app.security.deps import require
from tests.helpers.oidc import FakeIdP


@pytest.fixture
def idp(respx_mock):
    from app.security.oidc import reset_oidc_client

    reset_oidc_client()
    fake = FakeIdP()
    fake.mock_metadata(respx_mock)
    yield fake
    reset_oidc_client()


def add_test_routes(app):
    router = APIRouter()

    @router.get("/api/v1/_test/alerts-read")
    async def alerts_read(principal=Depends(require("alerts:read"))):
        return {"kind": principal.kind, "display": principal.display}

    @router.get("/api/v1/_test/boom")
    async def boom(principal=Depends(require("alerts:read"))):
        raise RuntimeError("internal detail xyz")

    app.include_router(router)


async def test_security_headers_are_set(client):
    r = await client.get("/api/health/live")
    assert r.status_code == 200
    h = r.headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "no-referrer"
    assert h["x-frame-options"] == "DENY"
    assert "default-src 'none'" in h["content-security-policy"]
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["cache-control"] == "no-store"
    assert h["cross-origin-opener-policy"] == "same-origin"
    assert "strict-transport-security" not in h  # only behind https


async def test_hsts_is_sent_for_https_deployments(client, settings_env):
    settings_env(public_base_url="https://cti.example.com")
    r = await client.get("/api/health/live")
    assert r.headers["strict-transport-security"].startswith("max-age=")


async def test_request_id_is_echoed_only_when_well_formed(client):
    r = await client.get("/api/health/live", headers={"X-Request-ID": "abc-123"})
    assert r.headers["x-request-id"] == "abc-123"
    r = await client.get("/api/health/live", headers={"X-Request-ID": "bad id <script>"})
    assert r.headers["x-request-id"] != "bad id <script>"
    assert len(r.headers["x-request-id"]) == 32


async def test_oversized_bodies_are_rejected(make_client):
    admin = await make_client("admin")
    r = await admin.post(
        "/api/v1/assets",
        content=b'{"type": "brand", "value": "' + b"x" * 2_000_000 + b'"}',
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 413


async def test_read_rate_limit_returns_429_with_retry_after(client, settings_env):
    settings_env(rate_limit_enabled=True, rate_limit_read_per_minute=3)
    statuses = [(await client.get("/api/auth/me")).status_code for _ in range(4)]
    assert statuses[:3] == [401, 401, 401]
    assert statuses[3] == 429
    r = await client.get("/api/auth/me")
    assert int(r.headers["retry-after"]) >= 1
    assert r.json()["error"]["code"] == "rate_limited"


async def test_health_is_exempt_from_rate_limits(client, settings_env):
    settings_env(rate_limit_enabled=True, rate_limit_read_per_minute=1)
    statuses = [(await client.get("/api/health/live")).status_code for _ in range(5)]
    assert statuses == [200] * 5


async def test_login_has_its_own_stricter_bucket(client, idp, settings_env):
    settings_env(rate_limit_enabled=True, rate_limit_login_per_minute=2)
    statuses = [(await client.get("/api/auth/login")).status_code for _ in range(3)]
    assert statuses == [302, 302, 429]


async def test_unsafe_requests_need_a_valid_csrf_token(make_client):
    admin = await make_client("admin")
    payload = {"type": "domain", "value": "csrf.example.com"}
    no_token = await admin.post("/api/v1/assets", json=payload, headers={"X-CSRF-Token": ""})
    assert no_token.status_code == 403 and no_token.json()["error"]["code"] == "csrf_failed"
    wrong = await admin.post("/api/v1/assets", json=payload, headers={"X-CSRF-Token": "wrong"})
    assert wrong.status_code == 403
    foreign = await admin.post("/api/v1/assets", json=payload, headers={"Origin": "https://evil.example"})
    assert foreign.status_code == 403
    headers_without_origin = {k: v for k, v in admin.headers.items() if k.lower() != "origin"}
    async with httpx.AsyncClient(
        transport=admin._transport, base_url="http://testserver", headers=headers_without_origin
    ) as bare:
        missing_origin = await bare.post("/api/v1/assets", json=payload)
    assert missing_origin.status_code == 403
    ok = await admin.post("/api/v1/assets", json=payload)
    assert ok.status_code == 201


async def test_service_bearer_token_gets_only_service_scopes(app, client, idp):
    add_test_routes(app)
    token = idp.mint(
        idp.claims(
            aud="sentinel-api", azp="siem-connector", nonce=None, realm_access={"roles": ["sentinel-service-reader"]}
        )
    )
    headers = {"Authorization": f"Bearer {token}"}
    ok = await client.get("/api/v1/_test/alerts-read", headers=headers)
    assert ok.status_code == 200
    assert ok.json() == {"kind": "service", "display": "service:siem-connector"}
    assert (await client.get("/api/v1/assets", headers=headers)).status_code == 403


async def test_bearer_token_from_unregistered_client_is_rejected(app, client, idp):
    add_test_routes(app)
    token = idp.mint(idp.claims(aud="sentinel-api", azp="someone-else", nonce=None))
    r = await client.get("/api/v1/_test/alerts-read", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "invalid_token"


async def test_errors_use_the_envelope(client):
    r = await client.get("/api/v1/does-not-exist")
    assert r.status_code == 404
    body = r.json()
    assert body["error"]["code"] == "not_found"
    assert "request_id" in body["error"]


async def test_validation_errors_do_not_echo_input(make_client):
    admin = await make_client("admin")
    r = await admin.post("/api/v1/assets", json={"type": "domain", "value": "SECRET-VALUE-123 !!", "criticality": 9})
    assert r.status_code == 422
    assert "SECRET-VALUE-123" not in r.text
    assert r.json()["error"]["code"] == "validation_error"


async def test_unhandled_errors_are_generic(app, make_client):
    add_test_routes(app)
    viewer = await make_client("viewer")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://testserver",
        headers=viewer.headers,
    ) as c:
        r = await c.get("/api/v1/_test/boom")
    assert r.status_code == 500
    assert "internal detail" not in r.text
    assert r.json()["error"]["code"] == "internal_error"
    assert r.json()["error"]["request_id"] == r.headers["x-request-id"]
    assert r.headers["x-content-type-options"] == "nosniff"


async def test_forbidden_requests_are_audited(make_client, session):
    from sqlalchemy import select

    from app.models import AuditLog

    viewer = await make_client("viewer")
    r = await viewer.post("/api/v1/assets", json={"type": "domain", "value": "x.example.com"})
    assert r.status_code == 403
    entries = (await session.execute(select(AuditLog).where(AuditLog.action == "authz.denied"))).scalars().all()
    assert len(entries) == 1
    assert entries[0].details["permission"] == "assets:write"
    assert entries[0].outcome == "denied"
