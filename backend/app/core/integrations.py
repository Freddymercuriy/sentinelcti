"""Integration credentials: write-only secrets encrypted at rest, decrypted only inside workers/services.

Naming convention: one integration per external service, named after its kind
(``nvd``, ``abusech``, ``otx``, ``misp``, ``hibp``, ``keycloak_admin`` ...).
"""

from __future__ import annotations

import json
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import crypto
from app.models import Integration, utcnow

_SECRETISH_KEY = re.compile(r"(password|passwd|secret|token|api[_-]?key|auth[_-]?key|private[_-]?key|credential)", re.I)
MAX_CONFIG_BYTES = 4096


def validate_config(config: dict[str, Any]) -> dict[str, Any]:
    """Non-secret settings only; refuses keys that look like credentials."""
    if len(json.dumps(config, default=str)) > MAX_CONFIG_BYTES:
        raise ValueError("config is too large")

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if _SECRETISH_KEY.search(str(key)):
                    raise ValueError("config keys must not hold secrets; use the write-only secret field")
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(config)
    return config


def secret_context(name: str) -> str:
    return f"integration:{name}"


async def get_integration(session: AsyncSession, name: str) -> Integration | None:
    return await session.scalar(select(Integration).where(Integration.name == name))


async def get_secret(session: AsyncSession, name: str) -> str | None:
    """Plaintext secret for an enabled integration, or ``None``. Never log the return value."""
    integ = await get_integration(session, name)
    if integ is None or not integ.enabled or not integ.secret_ciphertext:
        return None
    return await crypto.decrypt_secret(integ.secret_ciphertext, context=secret_context(integ.name))


async def set_secret(integ: Integration, secret: str) -> None:
    integ.secret_ciphertext = await crypto.encrypt_secret(secret, context=secret_context(integ.name))
    integ.secret_fingerprint = crypto.secret_fingerprint(secret)
    integ.secret_updated_at = utcnow()


def clear_secret(integ: Integration) -> None:
    integ.secret_ciphertext = None
    integ.secret_fingerprint = None
    integ.secret_updated_at = utcnow()
