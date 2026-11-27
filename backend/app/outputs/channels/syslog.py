"""Syslog CEF channel: RFC 5424 frames over UDP, TCP or TLS (octet counting for TCP/TLS, RFC 6587/5425).

The host is SSRF-checked at save and at send time, and the connection goes to the address that passed the
check (no second DNS lookup to rebind). TLS verifies the certificate chain and the configured host name.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import re
import ssl
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core import ssrf
from app.outputs import cef
from app.outputs.channels.base import Channel, check_host_port
from app.outputs.messages import Message

TIMEOUT_SECONDS = 10.0
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$")


def tls_context() -> ssl.SSLContext:
    """Certificate and host-name verification against the system trust store (tests swap the trust store)."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class SyslogConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "tls", "udp"]

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        host = value.strip().lower()
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
        if not _HOSTNAME_RE.match(host):
            raise ValueError("host must be a DNS name or an IP address")
        return host.rstrip(".")


async def _send_stream(address: str, port: int, data: bytes, *, tls_host: str | None) -> None:
    ssl_ctx = tls_context() if tls_host else None
    _, writer = await asyncio.wait_for(
        asyncio.open_connection(address, port, ssl=ssl_ctx, server_hostname=tls_host),
        timeout=TIMEOUT_SECONDS,
    )
    try:
        writer.write(data)
        await asyncio.wait_for(writer.drain(), timeout=TIMEOUT_SECONDS)
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), timeout=TIMEOUT_SECONDS)


async def _send_udp(address: str, port: int, data: bytes) -> None:
    loop = asyncio.get_running_loop()
    transport, _ = await asyncio.wait_for(
        loop.create_datagram_endpoint(asyncio.DatagramProtocol, remote_addr=(address, port)),
        timeout=TIMEOUT_SECONDS,
    )
    try:
        transport.sendto(data)
    finally:
        transport.close()


class SyslogCefChannel(Channel):
    type = "syslog_cef"
    config_model = SyslogConfig
    accepts_secret = False

    @classmethod
    async def check_destination(cls, config: Any, secret: str | None) -> None:
        await check_host_port(config.host, config.port)

    async def send(self, message: Message) -> None:
        host, port, protocol = self.config["host"], int(self.config["port"]), self.config["protocol"]
        target = await ssrf.validate_host_port(host, port)
        frame = cef.rfc5424(cef.message_to_cef(message), severity=message.severity, msgid=message.kind)
        address = target.addresses[0]
        if protocol == "udp":
            await _send_udp(address, port, frame)
        else:
            await _send_stream(address, port, cef.octet_frame(frame), tls_host=host if protocol == "tls" else None)
