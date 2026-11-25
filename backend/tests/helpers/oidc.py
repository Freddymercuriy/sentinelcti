"""Test-only fake OIDC provider: RSA keys, JWKS, discovery and token minting for respx mocks."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ISSUER = "https://idp.test/realms/sentinel"
CLIENT_ID = "sentinel-web"


def new_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@dataclass
class FakeIdP:
    issuer: str = ISSUER
    keys: dict[str, Any] = field(default_factory=lambda: {"k1": new_rsa_key()})
    active_kid: str = "k1"

    @property
    def discovery(self) -> dict[str, Any]:
        base = f"{self.issuer}/protocol/openid-connect"
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{base}/auth",
            "token_endpoint": f"{base}/token",
            "jwks_uri": f"{base}/certs",
            "end_session_endpoint": f"{base}/logout",
            "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"],
        }

    def jwks(self, kids: list[str] | None = None) -> dict[str, Any]:
        keys = []
        for kid, key in self.keys.items():
            if kids is not None and kid not in kids:
                continue
            jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
            jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
            keys.append(jwk)
        return {"keys": keys}

    def claims(self, **overrides: Any) -> dict[str, Any]:
        now = int(time.time())
        base: dict[str, Any] = {
            "iss": self.issuer,
            "aud": CLIENT_ID,
            "azp": CLIENT_ID,
            "sub": "user-1",
            "iat": now,
            "exp": now + 300,
            "nonce": "nonce-1",
            "email": "alice@example.com",
            "name": "Alice Analyst",
            "realm_access": {"roles": ["sentinel-analyst", "offline_access"]},
            "amr": ["pwd", "otp"],
            "sid": str(uuid.uuid4()),
        }
        base.update(overrides)
        return {k: v for k, v in base.items() if v is not None}

    def mint(self, claims: dict[str, Any], *, kid: str | None = None, alg: str = "RS256", key: Any = None) -> str:
        kid = kid or self.active_kid
        signing_key = key if key is not None else self.keys[kid]
        return jwt.encode(claims, signing_key, algorithm=alg, headers={"kid": kid})

    def mint_unsigned(self, claims: dict[str, Any]) -> str:
        """`alg: none` token (must always be rejected)."""
        header = _b64url(json.dumps({"alg": "none", "typ": "JWT", "kid": self.active_kid}).encode())
        payload = _b64url(json.dumps(claims).encode())
        return f"{header}.{payload}."

    def mint_hs256_with_public_key(self, claims: dict[str, Any]) -> str:
        """Algorithm-confusion attack: HMAC-sign with the RSA *public* key bytes."""
        pem = (
            self.keys[self.active_kid]
            .public_key()
            .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT", "kid": self.active_kid}).encode())
        payload = _b64url(json.dumps(claims).encode())
        sig = hmac.new(pem, f"{header}.{payload}".encode(), hashlib.sha256).digest()
        return f"{header}.{payload}.{_b64url(sig)}"

    def mock_metadata(self, respx_mock: Any) -> None:
        respx_mock.get(f"{self.issuer}/.well-known/openid-configuration").respond(json=self.discovery)
        respx_mock.get(self.discovery["jwks_uri"]).respond(json=self.jwks())
