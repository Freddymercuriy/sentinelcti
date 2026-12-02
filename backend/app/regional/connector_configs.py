"""Per-connector ``feed_sources.config`` shapes for Module 8 sources, validated when a source is saved.

One strict pydantic model per connector (unknown keys are refused). Rules:

* ``rss``/``html``: a public https URL, SSRF-checked with ``app.core.ssrf.validate_url`` at save time (the
  connectors check again before every fetch); ``html`` may add CSS selectors and ``max_items``;
* ``gdelt``: a short ``query`` and GDELT's FIPS country codes (``TI`` = Tajikistan, ``TX`` = Turkmenistan);
* ``ransomwarelive``: ISO 3166 alpha-2 codes of the five countries;
* ``telegram_web``/``telegram_mtproto``: a public channel username; ``invite_approved_ref`` (mtproto only) is a
  legal reference, stored but unused in this stage;
* ``onion``: a v3 ``http://<56 base32>.onion`` address and up to 10 list paths. Never resolved here (DNS for
  .onion would leak the lookup); onion sources are never seeded as candidates.

The config is never a place for credentials: keys that look like secrets are refused (connector credentials live in
``integrations`` as write-only secrets). Error messages name the field and the rule, never the submitted value.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError, field_validator

from app.core import ssrf
from app.core.integrations import validate_config as reject_secret_keys
from app.models.intel import REGIONAL_CONNECTOR_KEYS
from app.models.regional import COUNTRIES, LEGAL_REF_PATTERN, MAX_LEGAL_REF

Resolver = Callable[[str], Awaitable[list[str]]]

GDELT_FIPS = ("UZ", "KZ", "KG", "TI", "TX")  # GDELT sourcecountry/FIPS 10-4: TI = Tajikistan, TX = Turkmenistan
TELEGRAM_CHANNEL_PATTERN = r"^[A-Za-z][A-Za-z0-9_]{3,31}$"
ONION_V3_PATTERN = r"^http://[a-z2-7]{56}\.onion/?$"
MAX_URL = 2048
# integrations.validate_config covers password/secret/token/api key/credential; headers, cookies and sessions are
# just as much credentials when they sit in a source config.
_MORE_SECRET_KEYS = re.compile(r"(authorization|cookie|session|header)", re.I)

Selector = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[^\r\n\x00]+$")]
LegalRef = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=2, max_length=MAX_LEGAL_REF, pattern=LEGAL_REF_PATTERN)
]


class ConfigError(ValueError):
    """The submitted config is not valid for the connector. The message is safe to show and to log."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _check_https(value: str) -> str:
    from urllib.parse import urlsplit

    if len(value) > MAX_URL:
        raise ValueError(f"url must be at most {MAX_URL} characters")
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises on a malformed port
    except ValueError:
        raise ValueError("url is malformed") from None
    if parts.scheme != "https":
        raise ValueError("url must use https")
    if parts.username is not None or parts.password is not None:
        raise ValueError("credentials in the url are not allowed")
    if not parts.hostname:
        raise ValueError("url has no host")
    return value


class WebConfig(_Strict):
    needs_ssrf_check: ClassVar[bool] = True
    url: str

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        return _check_https(value.strip())


class RssConfig(WebConfig):
    pass


class HtmlConfig(WebConfig):
    list_selector: Selector | None = None
    item_selector: Selector | None = None
    title_selector: Selector | None = None
    link_selector: Selector | None = None
    date_selector: Selector | None = None
    max_items: int | None = Field(default=None, ge=1, le=200)


class GdeltConfig(_Strict):
    query: str = Field(min_length=1, max_length=200)
    countries: list[str] = Field(min_length=1, max_length=len(GDELT_FIPS))

    @field_validator("countries")
    @classmethod
    def _countries(cls, value: list[str]) -> list[str]:
        if not set(value) <= set(GDELT_FIPS) or len(set(value)) != len(value):
            raise ValueError(f"countries must be distinct FIPS codes from {', '.join(GDELT_FIPS)}")
        return value


class RansomwareLiveConfig(_Strict):
    countries: list[str] = Field(min_length=1, max_length=len(COUNTRIES))

    @field_validator("countries")
    @classmethod
    def _countries(cls, value: list[str]) -> list[str]:
        if not set(value) <= set(COUNTRIES) or len(set(value)) != len(value):
            raise ValueError(f"countries must be distinct codes from {', '.join(COUNTRIES)}")
        return value


class TelegramWebConfig(_Strict):
    channel: str = Field(pattern=TELEGRAM_CHANNEL_PATTERN)


class TelegramMtprotoConfig(TelegramWebConfig):
    invite_approved_ref: LegalRef | None = None


class OnionConfig(_Strict):
    base_url: str = Field(pattern=ONION_V3_PATTERN)
    list_paths: list[Annotated[str, StringConstraints(max_length=200, pattern=r"^/[^\s]*$")]] = Field(
        min_length=1, max_length=10
    )


CONFIG_MODELS: dict[str, type[_Strict]] = {
    "rss": RssConfig,
    "html": HtmlConfig,
    "gdelt": GdeltConfig,
    "ransomwarelive": RansomwareLiveConfig,
    "telegram_web": TelegramWebConfig,
    "telegram_mtproto": TelegramMtprotoConfig,
    "onion": OnionConfig,
}
assert set(CONFIG_MODELS) == set(REGIONAL_CONNECTOR_KEYS)


def _describe(error: ValidationError) -> str:
    """Field names and rules only: pydantic's own messages may quote the input."""
    parts = []
    for item in error.errors(include_input=False, include_url=False):
        location = ".".join(str(p) for p in item["loc"]) or "config"
        if item["type"] == "extra_forbidden":
            parts.append(f"{location}: extra fields are not allowed")
        elif item["type"] == "string_pattern_mismatch":
            parts.append(f"{location}: invalid format")
        else:
            message = str(item["msg"]).removeprefix("Value error, ")
            parts.append(f"{location}: {message}")
    return "; ".join(parts)


def _reject_secrets(config: dict[str, Any]) -> None:
    try:
        reject_secret_keys(config)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if _MORE_SECRET_KEYS.search(str(key)):
                    raise ConfigError("config keys must not hold secrets; use the write-only secret field")
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(config)


def parse_source_config(connector: str, config: dict[str, Any]) -> dict[str, Any]:
    """Shape checks only (no DNS); the normalized config as it will be stored."""
    model = CONFIG_MODELS.get(connector)
    if model is None:
        raise ConfigError(f"connector must be one of {', '.join(REGIONAL_CONNECTOR_KEYS)}")
    if not isinstance(config, dict):
        raise ConfigError("config must be an object")
    _reject_secrets(config)
    try:
        parsed = model.model_validate(config)
    except ValidationError as exc:
        raise ConfigError(_describe(exc)) from None
    return parsed.model_dump(exclude_none=True)


async def validate_source_config(
    connector: str, config: dict[str, Any], *, resolve: Resolver | None = None
) -> dict[str, Any]:
    """Validate ``config`` for ``connector`` and SSRF-check web URLs; raises ``ConfigError``."""
    cleaned = parse_source_config(connector, config)
    if getattr(CONFIG_MODELS[connector], "needs_ssrf_check", False):
        try:
            await ssrf.validate_url(cleaned["url"], resolve=resolve)
        except ssrf.UnsafeDestination as exc:
            raise ConfigError(f"url: {exc}") from None
    return cleaned
