"""Per-connector ``feed_sources.config`` shapes for Module 8 sources, validated when a source is saved.

One strict pydantic model per connector (unknown keys are refused). Rules:

* ``rss``/``html``: a public https URL, SSRF-checked with ``app.core.ssrf.validate_url`` at save time (the
  connectors check again before every fetch), plus optional ``allowed_hosts`` (extra host names the source may be
  served from, each SSRF-checked too), ``max_bytes`` (may only lower the 2 MB cap), ``max_items`` and
  ``min_interval_seconds``. ``html`` adds a CSS-selector profile (``list_selector`` scope, ``item_selector`` and,
  relative to an item, ``link_selector``/``title_selector``/``date_selector``/``summary_selector``), ``date_formats``
  (``strptime`` patterns) and the optional same-host article fetch (``fetch_article``, ``article_selector``,
  ``max_articles_per_run`` <= 30). Selectors are compiled on save; ``check_enable`` requires the item/link/title
  selectors (and ``article_selector`` with ``fetch_article``) before an html source may be enabled;
* ``gdelt``: a short ``query``, GDELT's FIPS country codes (``TI`` = Tajikistan, ``TX`` = Turkmenistan) and
  ``max_records`` (<= 250, the API maximum);
* ``ransomwarelive``: ISO 3166 alpha-2 codes of the five countries and ``include_press``;
* ``telegram_web``: ``username``, a public channel username (Telegram: a-z, 0-9 and underscores, 5-32 characters,
  case-insensitive; https://core.telegram.org/method/account.updateUsername);
* ``telegram_mtproto``: either ``username``, or a private ``invite_link`` (``https://t.me/+<hash>`` or
  ``https://t.me/joinchat/<hash>``) that is accepted only together with ``invite_approval_ref``, the reference of the
  owner's recorded approval for that channel. Joining is not implemented: such a source fails its runs with
  ``invite_join_not_implemented`` (BACKLOG);
* ``onion`` (stage 6): a v3 ``http://<56 base32>.onion`` address the owner entered, 1-10 distinct list paths (one
  leading slash, RFC 3986 path/query characters only), the optional ``group`` the site belongs to and a selector
  profile like ``html`` (``list_selector``, ``item_selector``, ``victim_selector``, ``title_selector``,
  ``date_selector``, ``summary_selector``, ``date_formats``) plus ``max_bytes``, ``max_items`` and
  ``min_interval_seconds`` (>= 5 s between two requests). ``check_enable`` requires ``item_selector`` and a victim
  or title selector. Never resolved here (DNS for .onion would leak the lookup); onion sources are never seeded as
  candidates (DB CHECK) and their addresses are never searched for or derived.

The config is never a place for credentials: keys that look like secrets are refused (connector credentials live in
``integrations`` as write-only secrets). Error messages name the field and the rule, never the submitted value.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, ClassVar

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)
from selectolax.lexbor import LexborHTMLParser, SelectolaxError

from app.core import ssrf
from app.core.integrations import validate_config as reject_secret_keys
from app.models.intel import REGIONAL_CONNECTOR_KEYS
from app.models.regional import COUNTRIES, LEGAL_REF_PATTERN, MAX_LEGAL_REF

Resolver = Callable[[str], Awaitable[list[str]]]

GDELT_FIPS = ("UZ", "KZ", "KG", "TI", "TX")  # GDELT sourcecountry/FIPS 10-4: TI = Tajikistan, TX = Turkmenistan
TELEGRAM_USERNAME_PATTERN = r"^[A-Za-z0-9_]{5,32}$"  # core.telegram.org/method/account.updateUsername
TELEGRAM_INVITE_PATTERN = r"^https://t\.me/(?:\+|joinchat/)[A-Za-z0-9_-]{8,64}$"
ONION_V3_PATTERN = r"^http://[a-z2-7]{56}\.onion/?$"
MAX_URL = 2048
MAX_FETCH_BYTES = 2 * 1024 * 1024  # SENTINEL_REGIONAL_FETCH_MAX_BYTES default; a config can only lower it
HOSTNAME_PATTERN = r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
# integrations.validate_config covers password/secret/token/api key/credential; headers, cookies and sessions are
# just as much credentials when they sit in a source config.
_MORE_SECRET_KEYS = re.compile(r"(authorization|cookie|session|header)", re.I)

Selector = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[^\r\n\x00]+$")]
Hostname = Annotated[str, StringConstraints(strip_whitespace=True, max_length=253, pattern=HOSTNAME_PATTERN)]
DateFormat = Annotated[str, StringConstraints(min_length=2, max_length=40, pattern=r"^[^\r\n\x00]*%[^\r\n\x00]*$")]
# An onion list path: one leading slash (``//`` would leave the host), then RFC 3986 path and query characters (no
# whitespace, backslash or fragment). The onion client checks the same rule again before every request.
ListPath = Annotated[
    str,
    StringConstraints(
        max_length=200, pattern=r"^/(?:[A-Za-z0-9._~!$&'()*+,;=:@%?-][A-Za-z0-9._~!$&'()*+,;=:@%/?-]*)?$"
    ),
]
# The actor an onion site belongs to, as the owner names it (letters of any script, digits, space and . _ -).
GroupName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=2, max_length=64, pattern=r"^[\w][\w .-]*$")
]
_EMPTY_DOC = LexborHTMLParser("<html><body></body></html>")


def _compile_selector(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        _EMPTY_DOC.css(value)
    except SelectolaxError:
        raise ValueError("invalid CSS selector") from None
    return value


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
    allowed_hosts: list[Hostname] | None = Field(default=None, max_length=10)
    max_bytes: int | None = Field(default=None, ge=1024, le=MAX_FETCH_BYTES)
    max_items: int | None = Field(default=None, ge=1, le=500)
    min_interval_seconds: float | None = Field(default=None, ge=1, le=3600)

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        return _check_https(value.strip())

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts(cls, value: list[str] | None) -> list[str] | None:
        return sorted({host.lower() for host in value}) if value else None


class RssConfig(WebConfig):
    pass


class HtmlConfig(WebConfig):
    list_selector: Selector | None = None
    item_selector: Selector | None = None
    title_selector: Selector | None = None
    link_selector: Selector | None = None
    date_selector: Selector | None = None
    summary_selector: Selector | None = None
    date_formats: list[DateFormat] | None = Field(default=None, max_length=5)
    fetch_article: bool = False
    article_selector: Selector | None = None
    max_articles_per_run: int = Field(default=10, ge=1, le=30)
    max_items: int | None = Field(default=None, ge=1, le=200)

    @field_validator(
        "list_selector",
        "item_selector",
        "title_selector",
        "link_selector",
        "date_selector",
        "summary_selector",
        "article_selector",
    )
    @classmethod
    def _selector(cls, value: str | None) -> str | None:
        return _compile_selector(value)


class GdeltConfig(_Strict):
    query: str = Field(min_length=1, max_length=200)
    countries: list[str] = Field(min_length=1, max_length=len(GDELT_FIPS))
    max_records: int | None = Field(default=None, ge=1, le=250)
    min_interval_seconds: float | None = Field(default=None, ge=5, le=3600)

    @field_validator("countries")
    @classmethod
    def _countries(cls, value: list[str]) -> list[str]:
        if not set(value) <= set(GDELT_FIPS) or len(set(value)) != len(value):
            raise ValueError(f"countries must be distinct FIPS codes from {', '.join(GDELT_FIPS)}")
        return value


class RansomwareLiveConfig(_Strict):
    countries: list[str] = Field(min_length=1, max_length=len(COUNTRIES))
    include_press: bool = True

    @field_validator("countries")
    @classmethod
    def _countries(cls, value: list[str]) -> list[str]:
        if not set(value) <= set(COUNTRIES) or len(set(value)) != len(value):
            raise ValueError(f"countries must be distinct codes from {', '.join(COUNTRIES)}")
        return value


def _strip_at(value: Any) -> Any:
    return value.strip().removeprefix("@") if isinstance(value, str) else value


class TelegramWebConfig(_Strict):
    username: str = Field(pattern=TELEGRAM_USERNAME_PATTERN)

    @field_validator("username", mode="before")
    @classmethod
    def _username(cls, value: Any) -> Any:
        return _strip_at(value)


class TelegramMtprotoConfig(_Strict):
    username: str | None = Field(default=None, pattern=TELEGRAM_USERNAME_PATTERN)
    invite_link: str | None = Field(default=None, pattern=TELEGRAM_INVITE_PATTERN)
    invite_approval_ref: LegalRef | None = None

    @field_validator("username", mode="before")
    @classmethod
    def _username(cls, value: Any) -> Any:
        return _strip_at(value)

    @model_validator(mode="after")
    def _one_target(self) -> TelegramMtprotoConfig:
        if (self.username is None) == (self.invite_link is None):
            raise ValueError("give exactly one of username or invite_link")
        if self.invite_link is not None and self.invite_approval_ref is None:
            raise ValueError("invite_link needs invite_approval_ref (the owner's recorded approval for this channel)")
        if self.invite_link is None and self.invite_approval_ref is not None:
            raise ValueError("invite_approval_ref only applies to an invite_link")
        return self


class OnionConfig(_Strict):
    base_url: str = Field(pattern=ONION_V3_PATTERN)
    list_paths: list[ListPath] = Field(min_length=1, max_length=10)
    group: GroupName | None = None
    list_selector: Selector | None = None
    item_selector: Selector | None = None
    victim_selector: Selector | None = None
    title_selector: Selector | None = None
    date_selector: Selector | None = None
    summary_selector: Selector | None = None
    date_formats: list[DateFormat] | None = Field(default=None, max_length=5)
    max_bytes: int | None = Field(default=None, ge=1024, le=MAX_FETCH_BYTES)
    max_items: int | None = Field(default=None, ge=1, le=200)
    min_interval_seconds: float | None = Field(default=None, ge=5, le=3600)

    @field_validator("list_paths")
    @classmethod
    def _paths(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("list paths must be distinct")
        return value

    @field_validator(
        "list_selector", "item_selector", "victim_selector", "title_selector", "date_selector", "summary_selector"
    )
    @classmethod
    def _selector(cls, value: str | None) -> str | None:
        return _compile_selector(value)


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
    return parsed.model_dump(exclude_none=True, exclude_defaults=True)


async def validate_source_config(
    connector: str, config: dict[str, Any], *, resolve: Resolver | None = None
) -> dict[str, Any]:
    """Validate ``config`` for ``connector`` and SSRF-check web URLs and extra hosts; raises ``ConfigError``."""
    cleaned = parse_source_config(connector, config)
    if getattr(CONFIG_MODELS[connector], "needs_ssrf_check", False):
        try:
            await ssrf.validate_url(cleaned["url"], resolve=resolve)
        except ssrf.UnsafeDestination as exc:
            raise ConfigError(f"url: {exc}") from None
        for host in cleaned.get("allowed_hosts") or ():
            try:
                await ssrf.validate_url(f"https://{host}/", resolve=resolve)
            except ssrf.UnsafeDestination as exc:
                raise ConfigError(f"allowed_hosts: {exc}") from None
    return cleaned


ENABLE_REQUIREMENTS: dict[str, tuple[str, ...]] = {
    "html": ("item_selector", "link_selector", "title_selector"),
    "onion": ("item_selector",),
}


def check_enable(connector: str, config: dict[str, Any]) -> None:
    """Raise ``ConfigError`` when ``config`` is not complete enough to run (saving a disabled draft is allowed)."""
    missing = [name for name in ENABLE_REQUIREMENTS.get(connector, ()) if not config.get(name)]
    if connector == "html" and config.get("fetch_article") and not config.get("article_selector"):
        missing.append("article_selector")
    if connector == "onion" and not (config.get("victim_selector") or config.get("title_selector")):
        missing.append("victim_selector or title_selector")
    if missing:
        raise ConfigError(f"{', '.join(missing)}: required before this source can be enabled")
