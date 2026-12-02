"""Runtime configuration. Every setting maps to an env var prefixed ``SENTINEL_`` (e.g. ``SENTINEL_REDIS_URL``).

Complex values (lists, dicts) are passed as JSON, e.g. ``SENTINEL_OIDC_SERVICE_CLIENTS='["siem-connector"]'``.
In ``production`` the model refuses to load insecure combinations (see ``_production_problems``).
"""

from __future__ import annotations

import base64
import binascii
from functools import lru_cache
from typing import Any, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_EMPTY_IS_NONE = (
    "celery_broker_url",
    "opensearch_url",
    "oidc_discovery_url",
    "oidc_backchannel_base_url",
    "oidc_audience",
    "oidc_acr_values_request",
    "vault_addr",
    "vault_k8s_role",
    "smtp_host",
    "smtp_username",
    "outbound_proxy_url",
    "regional_llm_url",
    "darkweb_proxy_url",
)


def decode_key(value: SecretStr | None, name: str) -> bytes | None:
    """Decode a base64 32-byte key; ``None``/empty -> ``None``."""
    if value is None or not value.get_secret_value():
        return None
    try:
        key = base64.b64decode(value.get_secret_value(), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{name} must be base64-encoded") from None
    if len(key) != 32:
        raise ValueError(f"{name} must decode to 32 bytes")
    return key


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    # --- general
    environment: Literal["development", "test", "production"] = "development"
    public_base_url: str = "http://localhost:8088"
    log_level: str = "INFO"
    log_json: bool = True

    # --- data stores
    database_url: str = "postgresql+asyncpg://sentinel_app:sentinel_app@localhost:5432/sentinel"
    database_pool_size: int = 10
    database_echo: bool = False
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str | None = None
    opensearch_url: str | None = None
    opensearch_index: str = "sentinel-iocs"
    opensearch_username: str | None = None
    opensearch_password: SecretStr | None = None
    opensearch_verify_tls: bool = True

    # --- OIDC / MFA
    oidc_issuer: str = "http://localhost:8080/realms/sentinel"
    oidc_discovery_url: str | None = None
    oidc_backchannel_base_url: str | None = None
    oidc_client_id: str = "sentinel-web"
    oidc_client_secret: SecretStr = SecretStr("")
    oidc_scopes: str = "openid profile email"
    oidc_audience: str | None = None
    oidc_service_clients: list[str] = Field(default_factory=list)
    oidc_role_claim: str = "realm_access.roles"
    oidc_role_map: dict[str, str] = Field(
        default_factory=lambda: {
            "sentinel-admin": "admin",
            "sentinel-analyst": "analyst",
            "sentinel-viewer": "viewer",
            "sentinel-service-reader": "service_reader",
        }
    )
    oidc_allowed_algs: list[str] = Field(default_factory=lambda: ["RS256", "PS256", "ES256"])
    oidc_acr_values_request: str | None = None
    mfa_required: bool = True
    mfa_amr_values: list[str] = Field(default_factory=lambda: ["mfa", "otp", "totp", "hwk", "swk", "webauthn"])
    mfa_acr_values: list[str] = Field(default_factory=list)

    # --- sessions / browser
    session_cookie_name: str = "__Host-sentinel_session"
    session_cookie_secure: bool = True
    session_idle_timeout_seconds: int = 1800
    session_absolute_timeout_seconds: int = 28800
    allowed_origins: list[str] = Field(default_factory=list)
    trusted_proxy_hops: int = 0

    # --- crypto / Vault
    crypto_provider: Literal["local", "vault"] = "local"
    local_master_key: SecretStr | None = None
    blind_index_key: SecretStr | None = None
    vault_addr: str | None = None
    vault_token: SecretStr | None = None
    vault_k8s_role: str | None = None
    vault_k8s_jwt_path: str = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    vault_transit_mount: str = "transit"
    vault_integrations_key: str = "sentinel-integrations"
    vault_pii_key: str = "sentinel-pii"

    # --- abuse protection
    rate_limit_enabled: bool = True
    rate_limit_read_per_minute: int = 300
    rate_limit_write_per_minute: int = 60
    rate_limit_login_per_minute: int = 10
    rate_limit_export_per_minute: int = 5
    max_body_bytes: int = 1_048_576

    # --- outbound HTTP
    http_timeout_seconds: float = 30.0
    http_max_response_bytes: int = 64 * 1024 * 1024
    outbound_proxy_url: str | None = None
    outbound_allow_private_hosts: list[str] = Field(default_factory=list)
    user_agent: str = "SentinelCTI/0.1 (security-operations)"

    # --- mail
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_starttls: bool = True
    smtp_tls: bool = False
    smtp_from: str = "sentinel@localhost"

    # --- misc
    report_storage_dir: str = "/data/reports"
    default_lia_ref: str = "LIA-SENTINEL-001"

    # --- Module 8: Central Asia threat feed
    # RIPE delegated-extended IP->country refresh (app.regional.ipcountry). Off until the owner clears the legal
    # question on reusing RIPE data; the refresh task is not scheduled either way.
    regional_ipcountry_enabled: bool = False
    regional_ipcountry_url: str = "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"
    # Open-web collection (app.regional.fetch): a generic product User-Agent (never personal data), a per-response
    # byte cap (a source config can only lower it), a per-run item cap and the minimum interval between two
    # requests to one host (a source config can raise it, or lower it to 1 s at the least).
    regional_user_agent: str = "SentinelCTI-RegionalFeed/0.2 (+passive reader of published security news)"
    regional_fetch_max_bytes: int = 2 * 1024 * 1024
    regional_max_items_per_run: int = 200
    regional_min_host_interval_seconds: float = 5.0
    # Local LLM (app.regional.llm). The URL is operator configuration (e.g. the ollama-proxy), not user input, so it
    # is exempt from the private-address SSRF block; unset = no provider (rules-only classification).
    regional_llm_url: str | None = None
    regional_llm_model: str = "qwen3.5:9b"
    regional_llm_timeout_seconds: float = 180.0
    # Image analysis (app.regional.media; the media worker only): the quarantine volume, the wall-clock limits of the
    # sandboxed decoder and of Tesseract, and the Tesseract binary. Byte, pixel and per-item limits are fixed in
    # app.regional.media.policy (not configurable).
    regional_media_dir: str = "/data/media"
    regional_media_decode_timeout_seconds: float = Field(default=30.0, gt=0, le=300)
    regional_media_ocr_timeout_seconds: float = Field(default=120.0, gt=0, le=600)
    regional_tesseract_cmd: str = "tesseract"
    # Onion listings (Module 8 stage 6, app.regional.darkweb; the darkweb worker only). The Tor SOCKS5 proxy as
    # socks5h://host:port (names are resolved inside Tor). Set on the darkweb worker only: anywhere else an onion run
    # fails (there is no other transport and no clearnet fallback). The User-Agent is a generic browser string so the
    # reader does not name the organisation to a leak site; onion circuits are slow, hence the long timeout; the
    # spacing applies between two requests to one onion host.
    darkweb_proxy_url: str | None = None
    darkweb_user_agent: str = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
    darkweb_timeout_seconds: float = Field(default=60.0, gt=0, le=300)
    darkweb_min_host_interval_seconds: float = Field(default=10.0, ge=1, le=3600)

    @field_validator(*_EMPTY_IS_NONE, mode="before")
    @classmethod
    def _empty_to_none(cls, v: Any) -> Any:
        return None if isinstance(v, str) and not v.strip() else v

    @field_validator("public_base_url", "oidc_issuer")
    @classmethod
    def _strip_slash(cls, v: str) -> str:
        return v.rstrip("/")

    @model_validator(mode="after")
    def _validate(self) -> Settings:
        decode_key(self.local_master_key, "local_master_key")
        decode_key(self.blind_index_key, "blind_index_key")
        if self.crypto_provider == "local" and decode_key(self.local_master_key, "local_master_key") is None:
            raise ValueError("local_master_key is required when crypto_provider='local'")
        if self.crypto_provider == "vault" and not self.vault_addr:
            raise ValueError("vault_addr is required when crypto_provider='vault'")
        if self.environment == "production":
            problems = self._production_problems()
            if problems:
                raise ValueError("insecure production settings: " + "; ".join(problems))
        return self

    def _production_problems(self) -> list[str]:
        problems = []
        if self.crypto_provider != "vault":
            problems.append("crypto_provider must be 'vault'")
        if not self.session_cookie_secure:
            problems.append("session_cookie_secure must be true")
        if not self.session_cookie_name.startswith("__Host-"):
            problems.append("session_cookie_name must use the __Host- prefix")
        if not self.public_base_url.startswith("https://"):
            problems.append("public_base_url must be https")
        if not self.mfa_required:
            problems.append("mfa_required must be true")
        if not self.oidc_client_secret.get_secret_value():
            problems.append("oidc_client_secret is required")
        if decode_key(self.blind_index_key, "blind_index_key") is None:
            problems.append("blind_index_key is required")
        return problems

    # --- derived values
    @property
    def effective_allowed_origins(self) -> list[str]:
        return [o.rstrip("/") for o in (self.allowed_origins or [self.public_base_url])]

    @property
    def discovery_url(self) -> str:
        return self.oidc_discovery_url or f"{self.oidc_issuer}/.well-known/openid-configuration"

    @property
    def callback_url(self) -> str:
        return f"{self.public_base_url}/api/auth/callback"

    @property
    def local_master_key_bytes(self) -> bytes:
        key = decode_key(self.local_master_key, "local_master_key")
        if key is None:
            raise RuntimeError("local_master_key is not configured")
        return key

    @property
    def blind_index_key_bytes(self) -> bytes:
        key = decode_key(self.blind_index_key, "blind_index_key")
        if key is None:
            raise RuntimeError("blind_index_key is not configured (SENTINEL_BLIND_INDEX_KEY)")
        return key

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
