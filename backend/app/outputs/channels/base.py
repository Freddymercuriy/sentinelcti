"""Channel contract shared by every channel type.

``validate_config(config, secret)`` runs at save time: pydantic config model (``extra="forbid"``), secret
rules and the destination check (SSRF). It returns the normalized config to store and raises
``ChannelConfigError`` with a client-safe message. ``send(message)`` re-validates the destination right
before connecting, never follows redirects and raises on any failure; callers sanitize errors before storing
them (``app.outputs.sanitize``).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any, ClassVar

from pydantic import BaseModel, ValidationError

from app.core import ssrf
from app.core.http import FetchResult, fetch, outbound_client
from app.outputs.messages import Message

SEND_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 64 * 1024
MAX_SECRET_LENGTH = 2048


class ChannelConfigError(ValueError):
    """Invalid channel configuration or secret; the message is safe to show to the client."""

    def __init__(self, message: str, *, details: list[dict[str, Any]] | None = None) -> None:
        super().__init__(message)
        self.details = details


class DeliveryError(Exception):
    """A send attempt failed (e.g. non-2xx). Sanitize before storing: it may name the destination."""


def parse_config[M: BaseModel](model: type[M], config: Mapping[str, Any] | None) -> M:
    try:
        return model.model_validate(dict(config or {}))
    except ValidationError as exc:
        details = [
            {"loc": ["config", *err["loc"]], "msg": err["msg"], "type": err["type"]}
            for err in exc.errors(include_url=False, include_input=False, include_context=False)
        ]
        first = details[0]
        where = ".".join(str(p) for p in first["loc"])
        raise ChannelConfigError(f"invalid channel configuration: {where}: {first['msg']}", details=details) from None


async def check_url(url: str) -> ssrf.Target:
    try:
        return await ssrf.validate_url(url)
    except ssrf.UnsafeDestination as exc:
        raise ChannelConfigError(f"destination not allowed: {exc}") from None


async def check_host_port(host: str, port: int) -> ssrf.Target:
    try:
        return await ssrf.validate_host_port(host, port)
    except ssrf.UnsafeDestination as exc:
        raise ChannelConfigError(f"destination not allowed: {exc}") from None


async def post(
    url: str, *, content: bytes | None = None, json_body: Any = None, headers: dict[str, str] | None = None
) -> FetchResult:
    """POST to a user-configured destination: SSRF check at send time, no redirects, capped response."""
    await ssrf.validate_url(url)
    async with outbound_client(timeout=SEND_TIMEOUT_SECONDS) as client:
        kwargs: dict[str, Any] = {"headers": headers or {}}
        if content is not None:
            kwargs["content"] = content
        else:
            kwargs["json"] = json_body
        return await fetch(client, "POST", url, max_bytes=MAX_RESPONSE_BYTES, **kwargs)


def http_failure(service: str, result: FetchResult, detail: str = "") -> DeliveryError:
    if 300 <= result.status_code < 400:
        detail = detail or "redirects are not followed"
    suffix = f": {detail}" if detail else ""
    return DeliveryError(f"{service} returned HTTP {result.status_code}{suffix}")


ConfigModel = type[BaseModel]


class Channel(ABC):
    type: ClassVar[str]
    config_model: ClassVar[ConfigModel]
    secret_required: ClassVar[bool] = False
    accepts_secret: ClassVar[bool] = True

    def __init__(self, config: Mapping[str, Any] | None, secret: str | None = None) -> None:
        self.config: dict[str, Any] = dict(config or {})
        self.secret = secret

    @classmethod
    async def validate_config(cls, config: Mapping[str, Any] | None, secret: str | None) -> dict[str, Any]:
        model: BaseModel = parse_config(cls.config_model, config)
        cls.check_secret(secret or None)
        await cls.check_destination(model, secret or None)
        return model.model_dump(exclude_none=True)

    @classmethod
    def check_secret(cls, secret: str | None) -> None:
        if secret is not None and not cls.accepts_secret:
            raise ChannelConfigError(f"{cls.type} channels do not take a secret")
        if secret is None:
            if cls.secret_required:
                raise ChannelConfigError(f"{cls.type} channels require a secret")
            return
        if len(secret) > MAX_SECRET_LENGTH or any(ord(ch) < 32 or ord(ch) == 127 for ch in secret):
            raise ChannelConfigError("the secret is too long or contains control characters")

    @classmethod
    async def check_destination(cls, config: Any, secret: str | None) -> None:
        """Save-time destination check (SSRF); channels with a destination override this."""
        return None

    @abstractmethod
    async def send(self, message: Message) -> None:
        """Deliver ``message``; raise on any failure."""

    async def send_test(self, message: Message) -> None:
        """``POST /channels/{id}/test``: channels whose destination can be checked first override this."""
        await self.send(message)
