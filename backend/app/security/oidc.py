"""OpenID Connect relying party: discovery, PKCE, code exchange, ID/access token validation.

Security properties:
* discovery ``issuer`` must equal the configured issuer (mix-up protection);
* only asymmetric algorithms from ``oidc_allowed_algs`` (no ``none``/HS* confusion);
* ``iss``/``aud``/``exp``/``iat``/``sub`` required, ``nonce`` compared in constant time, ``azp`` checked for
  multi-audience tokens;
* JWKS cached, refetched on unknown ``kid`` at most every ``jwks_min_refresh_seconds``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from app.config import Settings, get_settings
from app.security.rbac import Role

_BACKCHANNEL_KEYS = ("token_endpoint", "jwks_uri", "userinfo_endpoint", "introspection_endpoint", "revocation_endpoint")


class OIDCError(Exception):
    """Authentication protocol failure (message is safe to log; never contains tokens)."""


@dataclass(frozen=True)
class PKCE:
    verifier: str
    challenge: str


def new_pkce() -> PKCE:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    return PKCE(verifier=verifier, challenge=challenge)


class OIDCClient:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        metadata_ttl_seconds: float = 3600.0,
        jwks_min_refresh_seconds: float = 10.0,
    ) -> None:
        self.s = settings or get_settings()
        self._md: dict[str, Any] | None = None
        self._md_at = 0.0
        self._md_ttl = metadata_ttl_seconds
        self._jwks: dict[str, dict[str, Any]] = {}
        self._jwks_at = 0.0
        self._jwks_min_refresh = jwks_min_refresh_seconds

    # ------------------------------------------------------------------ http helpers
    def _http(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=10.0, follow_redirects=False, headers={"User-Agent": self.s.user_agent})

    async def _get_json(self, url: str) -> dict[str, Any]:
        async with self._http() as client:
            try:
                resp = await client.get(url)
                resp.raise_for_status()
                data = resp.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise OIDCError(f"failed to fetch {url}: {type(exc).__name__}") from None
        if not isinstance(data, dict):
            raise OIDCError(f"unexpected document at {url}")
        return data

    # ------------------------------------------------------------------ discovery
    async def metadata(self) -> dict[str, Any]:
        if self._md is not None and time.monotonic() - self._md_at < self._md_ttl:
            return self._md
        md = await self._get_json(self.s.discovery_url)
        if str(md.get("issuer", "")).rstrip("/") != self.s.oidc_issuer.rstrip("/"):
            raise OIDCError("discovery issuer does not match the configured issuer")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not md.get(key):
                raise OIDCError(f"discovery document lacks {key}")
        if self.s.oidc_backchannel_base_url:
            public = self.s.oidc_issuer.rstrip("/")
            internal = self.s.oidc_backchannel_base_url.rstrip("/")
            md = dict(md)
            for key in _BACKCHANNEL_KEYS:
                value = md.get(key)
                if isinstance(value, str) and value.startswith(public):
                    md[key] = internal + value[len(public) :]
        self._md, self._md_at = md, time.monotonic()
        return md

    # ------------------------------------------------------------------ authorization code flow
    async def authorization_url(self, *, state: str, nonce: str, code_challenge: str, redirect_uri: str) -> str:
        md = await self.metadata()
        params = {
            "response_type": "code",
            "client_id": self.s.oidc_client_id,
            "redirect_uri": redirect_uri,
            "scope": self.s.oidc_scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        if self.s.oidc_acr_values_request:
            params["acr_values"] = self.s.oidc_acr_values_request
        endpoint = str(md["authorization_endpoint"])
        return endpoint + ("&" if "?" in endpoint else "?") + urlencode(params)

    async def exchange_code(self, *, code: str, code_verifier: str, redirect_uri: str) -> dict[str, Any]:
        md = await self.metadata()
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
        secret = self.s.oidc_client_secret.get_secret_value()
        auth: httpx.Auth | None = None
        if secret:
            auth = httpx.BasicAuth(self.s.oidc_client_id, secret)
        else:
            data["client_id"] = self.s.oidc_client_id
        async with self._http() as client:
            try:
                resp = await client.post(
                    str(md["token_endpoint"]), data=data, auth=auth if auth is not None else httpx.USE_CLIENT_DEFAULT
                )
            except httpx.HTTPError as exc:
                raise OIDCError(f"token endpoint unreachable: {type(exc).__name__}") from None
        if resp.status_code != 200:
            error = "unknown_error"
            try:
                error = str(resp.json().get("error", error))[:100]
            except ValueError:
                pass
            raise OIDCError(f"token exchange failed: {error}")
        body = resp.json()
        if not isinstance(body, dict) or "id_token" not in body:
            raise OIDCError("token response has no id_token")
        return body

    async def end_session_url(self, *, id_token_hint: str | None, post_logout_redirect_uri: str) -> str | None:
        md = await self.metadata()
        endpoint = md.get("end_session_endpoint")
        if not endpoint:
            return None
        params = {"post_logout_redirect_uri": post_logout_redirect_uri, "client_id": self.s.oidc_client_id}
        if id_token_hint:
            params = {"id_token_hint": id_token_hint, **params}
        return str(endpoint) + ("&" if "?" in str(endpoint) else "?") + urlencode(params)

    # ------------------------------------------------------------------ token validation
    async def _refresh_jwks(self, uri: str) -> None:
        data = await self._get_json(uri)
        keys: dict[str, dict[str, Any]] = {}
        for i, key in enumerate(data.get("keys", [])):
            if isinstance(key, dict) and key.get("use", "sig") == "sig":
                keys[str(key.get("kid") or f"_nokid{i}")] = key
        self._jwks, self._jwks_at = keys, time.monotonic()

    async def _key_for(self, kid: str | None, alg: str) -> Any:
        md = await self.metadata()
        missing = not self._jwks or (kid is not None and kid not in self._jwks)
        if missing and (not self._jwks or time.monotonic() - self._jwks_at >= self._jwks_min_refresh):
            await self._refresh_jwks(str(md["jwks_uri"]))
        if kid is None:
            if len(self._jwks) != 1:
                raise OIDCError("token has no kid")
            jwk = next(iter(self._jwks.values()))
        else:
            jwk = self._jwks.get(kid)  # type: ignore[assignment]
            if jwk is None:
                raise OIDCError("signing key not found")
        if jwk.get("alg") and jwk["alg"] != alg:
            raise OIDCError("key and token algorithm do not match")
        try:
            return jwt.PyJWK(jwk, algorithm=alg).key
        except jwt.PyJWTError:
            raise OIDCError("unusable signing key") from None

    async def _decode(self, token: str, *, audience: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise OIDCError("malformed token") from None
        alg = header.get("alg")
        if alg not in self.s.oidc_allowed_algs:
            raise OIDCError(f"algorithm {alg!r} is not allowed")
        key = await self._key_for(header.get("kid"), alg)
        try:
            return jwt.decode(
                token,
                key=key,
                algorithms=[alg],
                audience=audience,
                issuer=self.s.oidc_issuer,
                leeway=30,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise OIDCError(f"invalid token: {type(exc).__name__}") from None

    async def validate_id_token(self, token: str, *, nonce: str) -> dict[str, Any]:
        claims = await self._decode(token, audience=self.s.oidc_client_id)
        aud = claims.get("aud")
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.s.oidc_client_id:
            raise OIDCError("azp does not match client_id")
        if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OIDCError("nonce mismatch")
        return claims

    async def validate_access_token(self, token: str) -> dict[str, Any]:
        claims = await self._decode(token, audience=self.s.oidc_audience or self.s.oidc_client_id)
        client = claims.get("azp") or claims.get("client_id")
        if not client or client not in self.s.oidc_service_clients:
            raise OIDCError("client is not registered as a service client")
        return claims


def extract_roles(claims: dict[str, Any], claim_path: str, role_map: dict[str, str]) -> set[Role]:
    node: Any = claims
    for part in claim_path.split("."):
        if not isinstance(node, dict) or part not in node:
            return set()
        node = node[part]
    values = [node] if isinstance(node, str) else list(node) if isinstance(node, (list, tuple)) else []
    roles: set[Role] = set()
    for value in values:
        mapped = role_map.get(str(value))
        if mapped and mapped in Role._value2member_map_:
            roles.add(Role(mapped))
    return roles


def mfa_satisfied(claims: dict[str, Any], *, amr_values: Iterable[str], acr_values: Iterable[str]) -> bool:
    amr = claims.get("amr") or []
    if isinstance(amr, str):
        amr = [amr]
    if {str(a).lower() for a in amr} & {v.lower() for v in amr_values}:
        return True
    acr = claims.get("acr")
    return acr is not None and str(acr) in set(acr_values)


_client: OIDCClient | None = None


def get_oidc_client() -> OIDCClient:
    global _client
    if _client is None:
        _client = OIDCClient(get_settings())
    return _client


def reset_oidc_client() -> None:
    global _client
    _client = None
