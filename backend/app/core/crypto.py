"""Field/secret encryption, blind indexes and masking.

* ``CryptoProvider`` implementations: Vault Transit (prod) and local AES-256-GCM (dev/test).
  Ciphertexts are bound to a key name and a *context* string (Transit derived keys / AES-GCM AAD),
  so a ciphertext copied to another row or purpose will not decrypt.
* ``BlindIndex``: keyed HMAC-SHA256 for equality lookups on encrypted values (e.g. employee emails).
* Errors never include plaintext.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import unicodedata
from functools import lru_cache
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import get_settings
from app.core.vault import VaultClient


class CryptoError(Exception):
    """Encryption or decryption failed. Messages never contain plaintext."""


class CryptoProvider(Protocol):
    async def encrypt(self, plaintext: bytes, *, key: str, context: str) -> str: ...

    async def decrypt(self, ciphertext: str, *, key: str, context: str) -> bytes: ...


class LocalAesGcmProvider:
    """AES-256-GCM with per-key-name subkeys (HKDF) and the context as AAD. Dev/test only."""

    PREFIX = "local:v1:"

    def __init__(self, master_key: bytes) -> None:
        if len(master_key) != 32:
            raise ValueError("master key must be 32 bytes")
        self._master = master_key
        self._aeads: dict[str, AESGCM] = {}

    def _aead(self, key_name: str) -> AESGCM:
        aead = self._aeads.get(key_name)
        if aead is None:
            subkey = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=b"sentinelcti-local-v1", info=key_name.encode()
            ).derive(self._master)
            aead = self._aeads[key_name] = AESGCM(subkey)
        return aead

    async def encrypt(self, plaintext: bytes, *, key: str, context: str) -> str:
        nonce = os.urandom(12)
        ct = self._aead(key).encrypt(nonce, plaintext, context.encode())
        return self.PREFIX + base64.urlsafe_b64encode(nonce + ct).decode()

    async def decrypt(self, ciphertext: str, *, key: str, context: str) -> bytes:
        if not ciphertext.startswith(self.PREFIX):
            raise CryptoError("unsupported ciphertext format")
        try:
            blob = base64.urlsafe_b64decode(ciphertext[len(self.PREFIX) :].encode())
            if len(blob) < 12 + 16:
                raise ValueError("ciphertext too short")
            return self._aead(key).decrypt(blob[:12], blob[12:], context.encode())
        except (InvalidTag, ValueError, binascii.Error):
            raise CryptoError("decryption failed") from None


class VaultTransitProvider:
    """Vault Transit with derived keys (``derived=true``); the context selects the derived key."""

    def __init__(self, client: VaultClient, *, mount: str = "transit") -> None:
        self._client = client
        self._mount = mount

    async def encrypt(self, plaintext: bytes, *, key: str, context: str) -> str:
        try:
            return await self._client.transit_encrypt(self._mount, key, plaintext=plaintext, context=context.encode())
        except Exception as exc:
            raise CryptoError(f"vault encrypt failed ({type(exc).__name__})") from None

    async def decrypt(self, ciphertext: str, *, key: str, context: str) -> bytes:
        if not ciphertext.startswith("vault:v"):
            raise CryptoError("unsupported ciphertext format")
        try:
            return await self._client.transit_decrypt(self._mount, key, ciphertext=ciphertext, context=context.encode())
        except Exception as exc:
            raise CryptoError(f"vault decrypt failed ({type(exc).__name__})") from None


class BlindIndex:
    """Deterministic keyed hash for equality search over encrypted values."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("blind index key must be 32 bytes")
        self._key = key

    def compute(self, value: str, *, domain: str) -> bytes:
        normalized = unicodedata.normalize("NFKC", value).strip().lower()
        return hmac.new(self._key, domain.encode() + b"\x00" + normalized.encode(), hashlib.sha256).digest()


def mask_email(email: str) -> str:
    local, sep, domain = email.strip().rpartition("@")
    if not sep or not local or not domain:
        return "***"
    if len(local) == 1:
        return f"*@{domain}"
    return f"{local[0]}***@{domain}"


def secret_fingerprint(secret: str) -> str:
    """Short, non-reversible identifier for a secret (shown in the UI instead of the value)."""
    return hashlib.sha256(b"sentinelcti-fingerprint:" + secret.encode()).hexdigest()[:8]


# --------------------------------------------------------------------------- process-wide instances


@lru_cache
def get_crypto() -> CryptoProvider:
    s = get_settings()
    if s.crypto_provider == "vault":
        return VaultTransitProvider(VaultClient.from_settings(s), mount=s.vault_transit_mount)
    return LocalAesGcmProvider(s.local_master_key_bytes)


@lru_cache
def get_blind_index() -> BlindIndex:
    return BlindIndex(get_settings().blind_index_key_bytes)


def reset_crypto() -> None:
    get_crypto.cache_clear()
    get_blind_index.cache_clear()


async def encrypt_secret(plaintext: str, *, context: str) -> str:
    """Encrypt an integration/channel secret (API key, webhook URL, password)."""
    return await get_crypto().encrypt(plaintext.encode(), key=get_settings().vault_integrations_key, context=context)


async def decrypt_secret(ciphertext: str, *, context: str) -> str:
    raw = await get_crypto().decrypt(ciphertext, key=get_settings().vault_integrations_key, context=context)
    return raw.decode()


async def encrypt_pii(plaintext: str, *, context: str) -> str:
    """Encrypt a personal-data field (e.g. an employee email in an exposure)."""
    return await get_crypto().encrypt(plaintext.encode(), key=get_settings().vault_pii_key, context=context)


async def decrypt_pii(ciphertext: str, *, context: str) -> str:
    raw = await get_crypto().decrypt(ciphertext, key=get_settings().vault_pii_key, context=context)
    return raw.decode()
