"""syslog_cef channel against local asyncio TCP, UDP and TLS servers bound to 127.0.0.1 (allowlisted)."""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import re
import socket
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.core import ssrf
from app.outputs import channels
from app.outputs.channels import ChannelConfigError
from app.outputs.channels import syslog as syslog_channel
from tests.helpers.outputs_factories import sample_message


@pytest.fixture
def loopback_allowed(settings_env):
    return settings_env(outbound_allow_private_hosts=["127.0.0.1"])


class Capture:
    def __init__(self) -> None:
        self.chunks: list[bytes] = []
        self.event = asyncio.Event()

    async def wait(self, seconds: float = 5.0) -> bytes:
        await asyncio.wait_for(self.event.wait(), seconds)
        return b"".join(self.chunks)


async def start_stream_server(ssl_context: ssl.SSLContext | None = None):
    capture = Capture()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            capture.chunks.append(await reader.read())
        except (ConnectionError, ssl.SSLError):
            pass
        finally:
            capture.event.set()
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ssl_context)
    return server, server.sockets[0].getsockname()[1], capture


def parse_octet_frame(data: bytes) -> bytes:
    length, _, frame = data.partition(b" ")
    assert length.isdigit() and int(length) == len(frame)
    return frame


def self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sentinel-test-siem")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "siem.pem", tmp_path / "siem.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert_path, key_path)
    return server_ctx, cert_path


def config(port: int, protocol: str) -> dict:
    return {"host": "127.0.0.1", "port": port, "protocol": protocol}


# --------------------------------------------------------------------------- validation


async def test_syslog_validation(loopback_allowed):
    cls = channels.channel_class("syslog_cef")
    assert await cls.validate_config({"host": "127.0.0.1", "port": 6514, "protocol": "tls"}, None) == {
        "host": "127.0.0.1",
        "port": 6514,
        "protocol": "tls",
    }
    for bad, secret in [
        ({"host": "127.0.0.1", "port": 6514, "protocol": "relp"}, None),
        ({"host": "127.0.0.1", "port": 0, "protocol": "tcp"}, None),
        ({"host": "127.0.0.1", "port": 70000, "protocol": "udp"}, None),
        ({"host": "bad host!", "port": 514, "protocol": "udp"}, None),
        ({"port": 514, "protocol": "udp"}, None),
        ({"host": "127.0.0.1", "port": 514, "protocol": "udp", "facility": 4}, None),
        ({"host": "127.0.0.1", "port": 514, "protocol": "udp"}, "a-secret"),
    ]:
        with pytest.raises(ChannelConfigError):
            await cls.validate_config(bad, secret)


async def test_syslog_save_time_ssrf_check_without_allowlist():
    with pytest.raises(ChannelConfigError, match="non-public"):
        await channels.channel_class("syslog_cef").validate_config(config(514, "udp"), None)


# --------------------------------------------------------------------------- transports


async def test_tcp_uses_octet_counted_rfc5424_frames(loopback_allowed):
    server, port, capture = await start_stream_server()
    try:
        await channels.build_channel("syslog_cef", config(port, "tcp"), None).send(sample_message())
        frame = parse_octet_frame(await capture.wait())
    finally:
        server.close()
        await server.wait_closed()
    assert re.match(rb"^<82>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z \S+ sentinelcti - alert - CEF:0\|", frame)
    line = frame.split(b" - alert - ", 1)[1].decode()
    assert line.startswith("CEF:0|SentinelCTI|SentinelCTI|")
    assert "|vuln.asset_match|CVE-2024-3400 (CVSS 10.0, CISA KEV) affects vpn.example.com|10|" in line
    assert "cs2Label=asset cs2=vpn.example.com" in line


async def test_udp_sends_one_datagram_per_event_without_octet_counting(loopback_allowed):
    loop = asyncio.get_running_loop()
    received: asyncio.Queue[bytes] = asyncio.Queue()

    class Receiver(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            received.put_nowait(data)

    transport, _ = await loop.create_datagram_endpoint(Receiver, local_addr=("127.0.0.1", 0))
    port = transport.get_extra_info("sockname")[1]
    try:
        await channels.build_channel("syslog_cef", config(port, "udp"), None).send(sample_message(severity="medium"))
        datagram = await asyncio.wait_for(received.get(), 5)
    finally:
        transport.close()
    assert datagram.startswith(b"<84>1 ")
    assert b"|vuln.asset_match|" in datagram and b"|5|" in datagram


async def test_tls_verifies_the_server_certificate(loopback_allowed, tmp_path):
    server_ctx, _ = self_signed(tmp_path)
    server, port, capture = await start_stream_server(server_ctx)
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            await channels.build_channel("syslog_cef", config(port, "tls"), None).send(sample_message())
    finally:
        server.close()
        await server.wait_closed()
    assert b"".join(capture.chunks) == b""


async def test_tls_delivers_octet_counted_frames_to_a_trusted_server(loopback_allowed, tmp_path, monkeypatch):
    server_ctx, cert_path = self_signed(tmp_path)
    monkeypatch.setattr(syslog_channel, "tls_context", lambda: ssl.create_default_context(cafile=str(cert_path)))
    server, port, capture = await start_stream_server(server_ctx)
    try:
        await channels.build_channel("syslog_cef", config(port, "tls"), None).send(sample_message())
        frame = parse_octet_frame(await capture.wait())
    finally:
        server.close()
        await server.wait_closed()
    assert frame.startswith(b"<82>1 ") and b"CEF:0|SentinelCTI|" in frame


async def test_default_tls_context_requires_verification():
    ctx = syslog_channel.tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


async def test_connection_refused_raises(loopback_allowed):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with pytest.raises(OSError):
        await channels.build_channel("syslog_cef", config(port, "tcp"), None).send(sample_message())


async def test_send_time_ssrf_check(settings_env):
    server, port, capture = await start_stream_server()
    try:
        with pytest.raises(ssrf.UnsafeDestination):
            await channels.build_channel("syslog_cef", config(port, "tcp"), None).send(sample_message())
    finally:
        server.close()
        await server.wait_closed()
    assert capture.chunks == []
