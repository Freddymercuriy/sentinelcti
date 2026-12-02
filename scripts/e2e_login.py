#!/usr/bin/env python3
"""End-to-end check of the dev stack: health, OIDC code+PKCE login with TOTP, RBAC, Vault-encrypted secrets.

Run it through ``make e2e`` (uses the backend venv, which provides httpx and pyotp):

    cd backend && env -u PYTHONPATH uv run --frozen python ../scripts/e2e_login.py

Reads demo credentials and client secrets from the repository's ``.env`` (created by ``make gen-env``).
Talks only to http://localhost:8088 (edge proxy) and http://localhost:8080 (Keycloak); checks Postgres through
``docker compose exec``. Prints one line per check and exits non-zero on the first failure. Never prints secrets.

Module 8 (step 6, skipped with ``E2E_REGIONAL=0``): read-only GETs as the analyst. The regional API answers, the
admin-only status endpoints refuse the analyst, and every regional page returns 200. Nothing is switched on, no
source is run, and nothing reaches a third party (the analyst cannot call the LLM or Telegram status checks).
"""

from __future__ import annotations

import base64
import hashlib
import html
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pyotp

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("E2E_BASE_URL", "http://localhost:8088")
ISSUER = os.environ.get("E2E_ISSUER", "http://localhost:8080/realms/sentinel")
COMPOSE = ["docker", "compose", "-p", os.environ.get("COMPOSE_PROJECT", "sentinelcti")]

# Module 8 (Central Asia threat feed). Every static page under frontend/src/app/regional (a unit test keeps this in
# step with the files) and the read API an analyst uses; the status endpoints are regional:configure only.
REGIONAL_PAGES = (
    "/regional/overview",
    "/regional",
    "/regional/items",
    "/regional/review",
    "/regional/publications",
    "/regional/sources",
    "/regional/dictionary",
    "/regional/settings",
)
REGIONAL_API = (
    "overview",
    "incidents",
    "items",
    "review",
    "publications",
    "sources",
    "candidates",
    "dictionary",
    "settings",
)
REGIONAL_ADMIN_ONLY = ("llm/status", "telegram/status")


class CheckFailed(Exception):
    pass


def ok(msg: str) -> None:
    print(f"  ok  {msg}", flush=True)


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise CheckFailed(msg)
    ok(msg)


class LocalhostSecureCookies(http.cookiejar.DefaultCookiePolicy):
    """Browser-like cookie handling for the stdlib jar: browsers treat http://localhost as a secure context and
    send ``Secure`` cookies (Keycloak's AUTH_SESSION_ID, KC_RESTART) to it, and they ignore the legacy
    ``Version=1`` attribute Keycloak adds (the stdlib would treat those as disabled RFC 2965 cookies)."""

    def return_ok_version(self, cookie: http.cookiejar.Cookie, request: object) -> bool:
        return True

    def return_ok_secure(self, cookie: http.cookiejar.Cookie, request: object) -> bool:
        host = urlparse(request.get_full_url()).hostname  # type: ignore[attr-defined]
        return host in ("localhost", "127.0.0.1") or super().return_ok_secure(cookie, request)  # type: ignore[arg-type]


class Browser(httpx.Client):
    """httpx client with its own browser-like cookie jar (httpx copies cookies into a default-policy jar
    per request, so the policy is applied through event hooks instead)."""

    def __init__(self) -> None:
        self.jar = httpx.Cookies(http.cookiejar.CookieJar(policy=LocalhostSecureCookies()))
        super().__init__(
            follow_redirects=False,
            timeout=20.0,
            event_hooks={"request": [self._send_cookies], "response": [self._store_cookies]},
        )

    def _send_cookies(self, request: httpx.Request) -> None:
        request.headers.pop("cookie", None)
        self.jar.set_cookie_header(request)

    def _store_cookies(self, response: httpx.Response) -> None:
        self.jar.extract_cookies(response)


def browser() -> Browser:
    return Browser()


def load_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def form_action(page: str) -> str:
    m = re.search(r'<form[^>]*\baction="([^"]+)"', page)
    if not m:
        raise CheckFailed("no form on the Keycloak page")
    return html.unescape(m.group(1))


def totp_now(secret: str) -> str:
    """Current TOTP, avoiding the last 3 s of a step (the code could expire in flight)."""
    totp = pyotp.TOTP(secret)
    remaining = totp.interval - int(time.time()) % totp.interval
    if remaining <= 3:
        time.sleep(remaining + 0.5)
    return totp.now()


def keycloak_login(client: httpx.Client, auth_url: str, username: str, password: str, totp_secret: str) -> str:
    """Drive Keycloak's login pages (password, then OTP). Returns the final redirect (to the redirect_uri)."""
    r = client.get(auth_url)
    check(r.status_code == 200 and "kc-form-login" in r.text, f"{username}: Keycloak login page served")
    r = client.post(form_action(r.text), data={"username": username, "password": password, "credentialId": ""})
    check(r.status_code == 200 and 'name="otp"' in r.text, f"{username}: password accepted, OTP form required")
    for attempt in range(2):
        page = r.text
        r = client.post(form_action(page), data={"otp": totp_now(totp_secret), "login": "Sign In"})
        if r.status_code in (302, 303):
            break
        if attempt == 0 and 'name="otp"' in r.text:
            # Code already used in this time step (otpPolicyCodeReusable=false, e.g. a re-run): wait one step.
            time.sleep(30 - int(time.time()) % 30 + 0.5)
            continue
        raise CheckFailed(f"{username}: OTP rejected (HTTP {r.status_code})")
    location = r.headers["location"]
    check(location.startswith(f"{BASE}/api/auth/callback?"), f"{username}: TOTP accepted, redirected to the callback")
    return location


def app_login(env: dict[str, str], user: str) -> Browser:
    client = browser()
    r = client.get(f"{BASE}/api/auth/login", params={"return_to": "/"})
    check(r.status_code == 302, f"{user}: GET /api/auth/login -> 302")
    auth_url = r.headers["location"]
    q = parse_qs(urlparse(auth_url).query)
    check(
        auth_url.startswith(f"{ISSUER}/protocol/openid-connect/auth")
        and q.get("code_challenge_method") == ["S256"]
        and q.get("client_id") == ["sentinel-web"],
        f"{user}: redirect goes to Keycloak with PKCE S256",
    )
    callback = keycloak_login(
        client, auth_url, user, env[f"KC_DEMO_{user.upper()}_PASSWORD"], env[f"KC_DEMO_{user.upper()}_TOTP_SECRET"]
    )
    r = client.get(callback)
    check(r.status_code == 302, f"{user}: /api/auth/callback -> 302 (ID token valid, MFA satisfied, role mapped)")
    check("sentinel_session" in client.jar, f"{user}: session cookie set")
    return client


def direct_token_claims(env: dict[str, str], user: str) -> dict[str, object]:
    """Same code+PKCE flow, but the script redeems the code itself to show the raw ID token claims."""
    client = browser()
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    redirect_uri = f"{BASE}/api/auth/callback"
    params = {
        "response_type": "code",
        "client_id": "sentinel-web",
        "redirect_uri": redirect_uri,
        "scope": "openid profile email",
        "state": secrets.token_urlsafe(16),
        "nonce": secrets.token_urlsafe(16),
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    auth_url = str(httpx.URL(f"{ISSUER}/protocol/openid-connect/auth", params=params))
    callback = keycloak_login(
        client, auth_url, user, env[f"KC_DEMO_{user.upper()}_PASSWORD"], env[f"KC_DEMO_{user.upper()}_TOTP_SECRET"]
    )
    code = parse_qs(urlparse(callback).query)["code"][0]
    r = client.post(
        f"{ISSUER}/protocol/openid-connect/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
        auth=("sentinel-web", env["SENTINEL_OIDC_CLIENT_SECRET"]),
    )
    check(r.status_code == 200, f"{user}: code redeemed at the token endpoint")
    payload = r.json()["id_token"].split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def psql(sql: str) -> str:
    out = subprocess.run(  # noqa: S603 - fixed argv, SQL is a constant of this script
        [*COMPOSE, "exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "sentinel", "-tAc", sql],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return out.stdout.strip()


def expected_permissions(role: str) -> set[str] | None:
    try:
        sys.path.insert(0, str(ROOT / "backend"))
        from app.security.rbac import Role, permissions_for

        return set(permissions_for([Role(role)]))
    except Exception:  # the script still works without the backend sources
        return None


def regional_checks(analyst: Browser, *, web: bool) -> None:
    """Module 8 as the analyst: GETs only, so no gate, default or source is touched."""
    api = f"{BASE}/api/v1/regional"
    for path in REGIONAL_API:
        r = analyst.get(f"{api}/{path}")
        check(r.status_code == 200, f"analyst: GET /api/v1/regional/{path} -> {r.status_code}")
    overview = analyst.get(f"{api}/overview").json()
    check([w["days"] for w in overview["windows"]] == [7, 30], "analyst: regional overview has 7- and 30-day counts")
    switches = ", ".join(f"{k.removesuffix('_enabled')}={v}" for k, v in overview["pipeline"].items())
    print(f"  ..  regional pipeline as stored: {switches}", flush=True)
    for path in REGIONAL_ADMIN_ONLY:
        r = analyst.get(f"{api}/{path}")
        check(r.status_code == 403, f"analyst: GET /api/v1/regional/{path} -> {r.status_code} (admin only)")
    if not web:
        print("  --  regional page checks skipped (E2E_WEB=0)")
        return
    newest = analyst.get(f"{api}/incidents", params={"limit": 1}).json()["items"]
    pages = [*REGIONAL_PAGES, *(f"/regional/incidents/{i['id']}" for i in newest)]
    for page in pages:
        r = analyst.get(f"{BASE}{page}")
        check(r.status_code == 200, f"analyst: web {page} -> {r.status_code}")


def main() -> int:
    env = load_env(ROOT / ".env")
    started = time.monotonic()
    web = os.environ.get("E2E_WEB", "1" if (ROOT / "frontend" / "package.json").exists() else "0") == "1"
    print(f"SentinelCTI e2e against {BASE} (issuer {ISSUER})")

    # 1. readiness through the edge proxy
    r = httpx.get(f"{BASE}/api/health/ready", timeout=10)
    body = r.json()
    check(r.status_code == 200, "GET /api/health/ready -> 200")
    check(body["checks"].get("database") == "ok" and body["checks"].get("redis") == "ok", f"ready checks {body}")

    # 2. ID token claims as issued by Keycloak (proves the MFA configuration, independent of the app)
    claims = direct_token_claims(env, "viewer")
    amr = claims.get("amr") or []
    roles = (claims.get("realm_access") or {}).get("roles")  # type: ignore[attr-defined]
    check(isinstance(amr, list) and "otp" in amr, f"viewer: ID token amr={amr} acr={claims.get('acr')!r}")
    check(roles == ["sentinel-viewer"], f"viewer: ID token realm_access.roles={roles}")
    check(claims.get("iss") == ISSUER, f"viewer: ID token iss={claims.get('iss')}")

    # 3. analyst: full browser-style login through the app (BFF), then /api/auth/me
    analyst = app_login(env, "analyst")
    r = analyst.get(f"{BASE}/api/auth/me")
    check(r.status_code == 200, "analyst: GET /api/auth/me -> 200")
    me = r.json()
    check(me["roles"] == ["analyst"], f"analyst: roles={me['roles']}")
    perms = set(me["permissions"])
    want = expected_permissions("analyst")
    if want is not None:
        check(perms == want, f"analyst: {len(perms)} permissions match app.security.rbac for analyst")
    check(
        {"iocs:write", "alerts:write", "exposures:read_pii"} <= perms and "integrations:write" not in perms,
        "analyst: has analyst permissions and lacks admin-only integrations:write",
    )
    r = analyst.put(
        f"{BASE}/api/v1/integrations/nvd",
        json={"kind": "nvd", "secret": "x"},
        headers={"X-CSRF-Token": me["csrf_token"], "Origin": BASE},
    )
    check(r.status_code == 403, f"analyst: PUT /api/v1/integrations/nvd -> {r.status_code} (forbidden)")

    # 4. admin: write an integration secret, confirm it is stored as Vault Transit ciphertext
    admin = app_login(env, "admin")
    me = admin.get(f"{BASE}/api/auth/me").json()
    check(me["roles"] == ["admin"], f"admin: roles={me['roles']}")
    dummy = "e2e-dummy-" + secrets.token_hex(8)
    r = admin.put(
        f"{BASE}/api/v1/integrations/nvd",
        json={"kind": "nvd", "secret": dummy},
        headers={"X-CSRF-Token": me["csrf_token"], "Origin": BASE},
    )
    check(
        r.status_code == 200 and r.json().get("has_secret") is True,
        f"admin: PUT /api/v1/integrations/nvd -> {r.status_code}",
    )
    check(dummy not in r.text, "admin: response does not echo the secret")
    prefix = psql("SELECT left(secret_ciphertext, 9) FROM integrations WHERE name = 'nvd'")
    check(prefix.startswith("vault:"), f"postgres: integrations.secret_ciphertext starts with {prefix!r}")
    check(
        psql(f"SELECT count(*) FROM integrations WHERE secret_ciphertext LIKE '%{dummy}%'") == "0",  # noqa: S608
        "postgres: no plaintext",
    )
    mfa = psql(
        "SELECT details->>'mfa' FROM audit_log"
        " WHERE action = 'auth.login' AND outcome = 'success' ORDER BY id DESC LIMIT 1"
    )
    check(mfa == "true", f"audit_log: last auth.login records mfa={mfa}")
    ip = psql("SELECT host(ip) FROM audit_log WHERE action = 'auth.login' ORDER BY id DESC LIMIT 1")
    proxy_ip = env.get("SENTINEL_EDGE_PROXY_IP", "172.31.88.10")
    check(bool(ip) and ip != proxy_ip, f"audit_log: client ip {ip} taken from X-Forwarded-For (proxy is {proxy_ip})")

    # 5. machine client: client-credentials bearer token (role service-reader)
    r = httpx.post(
        f"{ISSUER}/protocol/openid-connect/token",
        data={"grant_type": "client_credentials"},
        auth=("siem-connector", env["SIEM_CONNECTOR_CLIENT_SECRET"]),
        timeout=10,
    )
    check(r.status_code == 200, "siem-connector: client_credentials token issued")
    bearer = {"Authorization": f"Bearer {r.json()['access_token']}"}
    r = httpx.get(f"{BASE}/api/v1/alerts", headers=bearer, timeout=10)
    check(r.status_code == 200, f"siem-connector: GET /api/v1/alerts -> {r.status_code}")
    r = httpx.get(f"{BASE}/api/v1/integrations", headers=bearer, timeout=10)
    check(r.status_code == 403, f"siem-connector: GET /api/v1/integrations -> {r.status_code} (forbidden)")

    # 6. Module 8 (regional): the read API and every regional page, as the analyst (skipped with E2E_REGIONAL=0)
    if os.environ.get("E2E_REGIONAL", "1") == "1":
        regional_checks(analyst, web=web)
    else:
        print("  --  regional checks skipped (E2E_REGIONAL=0)")

    # 7. logout ends the session
    r = analyst.post(
        f"{BASE}/api/auth/logout",
        headers={"X-CSRF-Token": analyst.get(f"{BASE}/api/auth/me").json()["csrf_token"], "Origin": BASE},
    )
    check(r.status_code == 200, "analyst: POST /api/auth/logout -> 200")
    check(analyst.get(f"{BASE}/api/auth/me").status_code == 401, "analyst: /api/auth/me after logout -> 401")

    # 8. web UI through the edge proxy (skipped when the stack runs without the frontend: E2E_WEB=0)
    if web:
        r = httpx.get(f"{BASE}/", timeout=20)
        csp = r.headers.get("content-security-policy", "")
        check(r.status_code == 200, f"web: GET / -> {r.status_code}")
        check("'nonce-" in csp and "frame-ancestors 'none'" in csp, "web: nonce-based CSP header from the app")
        check(len(r.headers.get_list("content-security-policy")) == 1, "web: exactly one CSP header (none at the edge)")
        nonce = csp.split("'nonce-", 1)[1].split("'", 1)[0]
        check(f'nonce="{nonce}"' in r.text, "web: rendered scripts carry the per-request nonce")
        r2 = httpx.get(f"{BASE}/", timeout=20)
        check(r2.headers.get("content-security-policy") != csp, "web: nonce changes per request")
        r = httpx.get(f"{BASE}/api/health/live", timeout=10)
        check(r.status_code == 200, "edge: /api still routed to the api next to the web UI")
    else:
        print("  --  web checks skipped (no frontend/package.json or E2E_WEB=0)")

    print(f"e2e passed in {time.monotonic() - started:.1f}s")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (CheckFailed, httpx.HTTPError, KeyError, subprocess.CalledProcessError) as exc:
        print(f"  FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
