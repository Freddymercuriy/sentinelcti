"""Channel registry: one class per ``CHANNEL_TYPES`` entry (see ``base.Channel`` for the contract)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app.outputs.channels.base import Channel, ChannelConfigError, DeliveryError
from app.outputs.channels.mail import EmailChannel
from app.outputs.channels.slack import SlackChannel
from app.outputs.channels.splunk import SplunkHecChannel
from app.outputs.channels.syslog import SyslogCefChannel
from app.outputs.channels.telegram import TelegramChannel
from app.outputs.channels.webhook import WebhookChannel

CHANNEL_CLASSES: dict[str, type[Channel]] = {
    cls.type: cls
    for cls in (SlackChannel, EmailChannel, WebhookChannel, SyslogCefChannel, SplunkHecChannel, TelegramChannel)
}


def channel_class(channel_type: str) -> type[Channel]:
    try:
        return CHANNEL_CLASSES[channel_type]
    except KeyError:
        raise ChannelConfigError(f"unknown channel type {channel_type!r}") from None


def build_channel(channel_type: str, config: Mapping[str, Any] | None, secret: str | None) -> Channel:
    return channel_class(channel_type)(config, secret)


__all__ = [
    "CHANNEL_CLASSES",
    "Channel",
    "ChannelConfigError",
    "DeliveryError",
    "build_channel",
    "channel_class",
]
