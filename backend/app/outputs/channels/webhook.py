"""Generic webhook: POST the JSON alert summary, signed with HMAC-SHA256 over ``f"{ts}.{body}"``.

Headers: ``X-Sentinel-Timestamp`` (unix seconds) and ``X-Sentinel-Signature: sha256=<hex>``, computed over the
exact bytes sent. Receivers should reject timestamps older than a few minutes (replay protection).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.outputs.channels.base import Channel, ChannelConfigError, check_url, http_failure, post
from app.outputs.messages import Message

MIN_KEY_LENGTH = 16


def sign(key: str, timestamp: str, body: bytes) -> str:
    return hmac.new(key.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


class WebhookConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=9, max_length=2048)


class WebhookChannel(Channel):
    type = "webhook"
    config_model = WebhookConfig
    secret_required = True

    @classmethod
    def check_secret(cls, secret: str | None) -> None:
        super().check_secret(secret)
        if secret is not None and len(secret) < MIN_KEY_LENGTH:
            raise ChannelConfigError(f"the HMAC signing key must be at least {MIN_KEY_LENGTH} characters")

    @classmethod
    async def check_destination(cls, config: Any, secret: str | None) -> None:
        await check_url(config.url)

    async def send(self, message: Message) -> None:
        if not self.secret:
            raise ChannelConfigError("webhook channel has no signing key")
        body = json.dumps(message.as_payload(), separators=(",", ":"), ensure_ascii=False).encode()
        timestamp = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            "X-Sentinel-Timestamp": timestamp,
            "X-Sentinel-Signature": f"sha256={sign(self.secret, timestamp, body)}",
            "X-Sentinel-Event": message.event_type,
            "X-Sentinel-Delivery": message.id,
        }
        result = await post(self.config["url"], content=body, headers=headers)
        if not result.ok:
            raise http_failure("webhook", result)
