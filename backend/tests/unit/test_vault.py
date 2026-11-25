import base64
import json

import httpx
import pytest

from app.core.crypto import CryptoError, VaultTransitProvider
from app.core.vault import VaultClient

ADDR = "https://vault.test:8200"


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


async def test_transit_encrypt_uses_derived_context_and_token(respx_mock):
    route = respx_mock.post(f"{ADDR}/v1/transit/encrypt/sentinel-integrations").respond(
        json={"data": {"ciphertext": "vault:v1:Zm9v"}}
    )
    provider = VaultTransitProvider(VaultClient(ADDR, token="root-token"), mount="transit")
    ct = await provider.encrypt(b"secret-value", key="sentinel-integrations", context="integration:nvd")
    assert ct == "vault:v1:Zm9v"
    sent = json.loads(route.calls.last.request.content)
    assert sent == {"plaintext": b64("secret-value"), "context": b64("integration:nvd")}
    assert route.calls.last.request.headers["X-Vault-Token"] == "root-token"


async def test_transit_decrypt_returns_plaintext(respx_mock):
    respx_mock.post(f"{ADDR}/v1/transit/decrypt/sentinel-pii").respond(
        json={"data": {"plaintext": b64("alice@example.com")}}
    )
    provider = VaultTransitProvider(VaultClient(ADDR, token="t"), mount="transit")
    out = await provider.decrypt("vault:v1:abc", key="sentinel-pii", context="exposure.email")
    assert out == b"alice@example.com"


async def test_vault_errors_raise_crypto_error_without_leaking_plaintext(respx_mock):
    respx_mock.post(f"{ADDR}/v1/transit/encrypt/k").respond(500, json={"errors": ["internal"]})
    provider = VaultTransitProvider(VaultClient(ADDR, token="t"), mount="transit")
    with pytest.raises(CryptoError) as exc:
        await provider.encrypt(b"TOP-SECRET-PLAINTEXT", key="k", context="c")
    assert "TOP-SECRET-PLAINTEXT" not in str(exc.value)


async def test_decrypt_rejects_non_vault_ciphertext():
    provider = VaultTransitProvider(VaultClient(ADDR, token="t"), mount="transit")
    with pytest.raises(CryptoError):
        await provider.decrypt("local:v1:abc", key="k", context="c")


async def test_kubernetes_auth_logs_in_once_and_reuses_token(respx_mock, tmp_path):
    jwt_file = tmp_path / "token"
    jwt_file.write_text("service-account-jwt")
    login = respx_mock.post(f"{ADDR}/v1/auth/kubernetes/login").respond(
        json={"auth": {"client_token": "k8s-token", "lease_duration": 3600}}
    )
    enc = respx_mock.post(f"{ADDR}/v1/transit/encrypt/k").respond(json={"data": {"ciphertext": "vault:v1:x"}})
    client = VaultClient(ADDR, k8s_role="sentinel-api", k8s_jwt_path=str(jwt_file))
    provider = VaultTransitProvider(client, mount="transit")
    await provider.encrypt(b"a", key="k", context="c")
    await provider.encrypt(b"b", key="k", context="c")
    assert login.call_count == 1
    assert json.loads(login.calls.last.request.content) == {"role": "sentinel-api", "jwt": "service-account-jwt"}
    assert enc.calls.last.request.headers["X-Vault-Token"] == "k8s-token"


async def test_kv_read_returns_secret_data(respx_mock):
    respx_mock.get(f"{ADDR}/v1/secret/data/sentinel/app").respond(
        json={"data": {"data": {"db_password": "pw"}, "metadata": {"version": 3}}}
    )
    client = VaultClient(ADDR, token="t")
    assert await client.kv_read("secret", "sentinel/app") == {"db_password": "pw"}


async def test_vault_client_does_not_follow_redirects(respx_mock):
    respx_mock.get(f"{ADDR}/v1/secret/data/x").respond(307, headers={"Location": "https://evil.test/"})
    client = VaultClient(ADDR, token="t")
    with pytest.raises(httpx.HTTPError):
        await client.kv_read("secret", "x")
