"""Minimal async HashiCorp Vault (or OpenBao) client: token or Kubernetes auth, Transit, KV v2."""

from __future__ import annotations

import asyncio
import base64
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

if TYPE_CHECKING:
    from app.config import Settings


class VaultClient:
    def __init__(
        self,
        addr: str,
        *,
        token: str | None = None,
        k8s_role: str | None = None,
        k8s_jwt_path: str | None = None,
        k8s_mount: str = "kubernetes",
        timeout: float = 10.0,
    ) -> None:
        if not token and not k8s_role:
            raise ValueError("VaultClient needs a token or a kubernetes role")
        self.addr = addr.rstrip("/")
        self._static_token = token
        self._k8s_role = k8s_role
        self._k8s_jwt_path = k8s_jwt_path
        self._k8s_mount = k8s_mount
        self._timeout = timeout
        self._token: str | None = None
        self._token_expiry = 0.0
        self._lock: asyncio.Lock | None = None

    @classmethod
    def from_settings(cls, s: Settings) -> VaultClient:
        assert s.vault_addr, "vault_addr is required"
        token = s.vault_token.get_secret_value() if s.vault_token else None
        return cls(s.vault_addr, token=token or None, k8s_role=s.vault_k8s_role, k8s_jwt_path=s.vault_k8s_jwt_path)

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=self.addr, timeout=self._timeout, follow_redirects=False)

    async def _get_token(self) -> str:
        if self._static_token:
            return self._static_token
        if self._token and time.monotonic() < self._token_expiry - 60:
            return self._token
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            if self._token and time.monotonic() < self._token_expiry - 60:
                return self._token
            jwt = (await asyncio.to_thread(Path(self._k8s_jwt_path or "").read_text)).strip()
            async with self._client() as c:
                r = await c.post(f"/v1/auth/{self._k8s_mount}/login", json={"role": self._k8s_role, "jwt": jwt})
                r.raise_for_status()
                auth = r.json()["auth"]
            token = str(auth["client_token"])
            self._token = token
            self._token_expiry = time.monotonic() + float(auth.get("lease_duration") or 300)
            return token

    async def _request(self, method: str, path: str, *, json: dict[str, Any] | None = None) -> dict[str, Any]:
        token = await self._get_token()
        async with self._client() as c:
            r = await c.request(method, f"/v1/{path}", json=json, headers={"X-Vault-Token": token})
            r.raise_for_status()
            return r.json()

    async def transit_encrypt(self, mount: str, key: str, *, plaintext: bytes, context: bytes | None = None) -> str:
        body: dict[str, Any] = {"plaintext": base64.b64encode(plaintext).decode()}
        if context is not None:
            body["context"] = base64.b64encode(context).decode()
        data = await self._request("POST", f"{mount}/encrypt/{key}", json=body)
        return str(data["data"]["ciphertext"])

    async def transit_decrypt(self, mount: str, key: str, *, ciphertext: str, context: bytes | None = None) -> bytes:
        body: dict[str, Any] = {"ciphertext": ciphertext}
        if context is not None:
            body["context"] = base64.b64encode(context).decode()
        data = await self._request("POST", f"{mount}/decrypt/{key}", json=body)
        return base64.b64decode(data["data"]["plaintext"])

    async def kv_read(self, mount: str, path: str) -> dict[str, Any]:
        data = await self._request("GET", f"{mount}/data/{path}")
        return dict(data["data"]["data"])
