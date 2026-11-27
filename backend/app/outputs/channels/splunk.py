"""Splunk HTTP Event Collector: ``POST {url}/services/collector/event`` with ``Authorization: Splunk <token>``.

Body: ``{time, sourcetype, index?, event}`` where ``event`` is the JSON alert summary. Success is HTTP 2xx with
HEC ``code`` 0; anything else is a failure carrying HEC's status text and code (never the token).
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.outputs.channels.base import Channel, ChannelConfigError, check_url, http_failure, post
from app.outputs.messages import Message

COLLECTOR_PATH = "/services/collector/event"
TOKEN_RE = re.compile(r"^[A-Za-z0-9-]{8,128}$")
_SUFFIX_RE = re.compile(r"/services/collector(/event)?/?$")


def collector_url(base_url: str) -> str:
    return base_url.rstrip("/") + COLLECTOR_PATH


class SplunkConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=9, max_length=2048)
    index: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{0,79}$")
    sourcetype: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_:.-]{0,99}$")

    @field_validator("url")
    @classmethod
    def _base_url(cls, value: str) -> str:
        url = value.strip()
        parts = urlsplit(url)
        if parts.query or parts.fragment:
            raise ValueError("the HEC URL must not contain a query string or fragment")
        return _SUFFIX_RE.sub("", url).rstrip("/")


class SplunkHecChannel(Channel):
    type = "splunk_hec"
    config_model = SplunkConfig
    secret_required = True

    @classmethod
    def check_secret(cls, secret: str | None) -> None:
        super().check_secret(secret)
        if secret is not None and not TOKEN_RE.match(secret):
            raise ChannelConfigError("the secret must be a Splunk HEC token")

    @classmethod
    async def check_destination(cls, config: Any, secret: str | None) -> None:
        await check_url(collector_url(config.url))

    async def send(self, message: Message) -> None:
        if not self.secret:
            raise ChannelConfigError("splunk_hec channel has no HEC token")
        body: dict[str, Any] = {
            "time": round(message.occurred_at.timestamp(), 3),
            "sourcetype": self.config.get("sourcetype") or f"sentinelcti:{message.kind}",
            "event": message.as_payload(),
        }
        if self.config.get("index"):
            body["index"] = self.config["index"]
        result = await post(
            collector_url(self.config["url"]), json_body=body, headers={"Authorization": f"Splunk {self.secret}"}
        )
        code, text = None, ""
        try:
            reply = result.json()
            if isinstance(reply, dict):
                code, text = reply.get("code"), str(reply.get("text") or "")
        except ValueError:
            text = result.text[:200]
        if not result.ok or code not in (None, 0):
            detail = f"{text} (code {code})" if code is not None else text
            raise http_failure("Splunk HEC", result, detail[:200])
