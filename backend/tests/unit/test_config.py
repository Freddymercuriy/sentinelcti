import base64

import pytest
from pydantic import ValidationError

from app.config import Settings

KEY = base64.b64encode(bytes(32)).decode()


def production(**overrides):
    values = {
        "environment": "production",
        "public_base_url": "https://cti.example.com",
        "crypto_provider": "vault",
        "vault_addr": "https://vault.example.com:8200",
        "session_cookie_name": "__Host-sentinel_session",
        "session_cookie_secure": True,
        "mfa_required": True,
        "oidc_client_secret": "s3cret",
        "blind_index_key": KEY,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def test_production_accepts_a_hardened_configuration():
    s = production()
    assert s.environment == "production"


@pytest.mark.parametrize(
    ("override", "fragment"),
    [
        ({"crypto_provider": "local", "local_master_key": KEY}, "crypto_provider"),
        ({"session_cookie_secure": False}, "session_cookie_secure"),
        ({"session_cookie_name": "sentinel_session"}, "__Host-"),
        ({"public_base_url": "http://cti.example.com"}, "https"),
        ({"mfa_required": False}, "mfa_required"),
        ({"oidc_client_secret": ""}, "oidc_client_secret"),
        ({"vault_addr": None}, "vault_addr"),
    ],
)
def test_production_rejects_insecure_options(override, fragment):
    with pytest.raises(ValidationError, match=fragment):
        production(**override)


def test_local_crypto_requires_a_master_key():
    with pytest.raises(ValidationError, match="local_master_key"):
        Settings(_env_file=None, environment="development", crypto_provider="local", local_master_key=None)


def test_keys_must_decode_to_32_bytes():
    with pytest.raises(ValidationError, match="32 bytes"):
        Settings(_env_file=None, environment="development", local_master_key=base64.b64encode(b"short").decode())


def test_allowed_origins_default_to_public_base_url():
    s = Settings(_env_file=None, environment="development", public_base_url="http://localhost:8088/")
    assert s.effective_allowed_origins == ["http://localhost:8088"]


def test_explicit_allowed_origins_are_normalized():
    s = Settings(
        _env_file=None,
        environment="development",
        allowed_origins=["https://a.example.com/", "https://b.example.com"],
    )
    assert s.effective_allowed_origins == ["https://a.example.com", "https://b.example.com"]
