"""``python -m app.regional.darkweb.check`` (``make darkweb-check``): show that the darkweb worker has no clearnet path.

Run it inside the darkweb worker (compose profile ``darkweb``; in Kubernetes ``kubectl exec`` into
``deploy/darkweb-worker``). Three assertions, all of which must hold:

1. a direct TCP connection to 1.1.1.1:443 fails (no route to the internet);
2. DNS resolution of example.com fails (no resolver that forwards to the internet);
3. Tor refuses a clearnet host: a SOCKS5 CONNECT for example.com:443 through ``SENTINEL_DARKWEB_PROXY_URL`` gets an
   error reply (``SocksPort ... OnionTrafficOnly``), never success.

It contacts no onion service and sends no HTTP request. Each line says PASS or FAIL; the exit code is 0 only when all
three pass.
"""

from __future__ import annotations

import os
import socket
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app.regional.darkweb.client import TorUnavailable, proxy_url

DIRECT_TARGET = ("1.1.1.1", 443)
DNS_NAME = "example.com"
CLEARNET_TARGET = ("example.com", 443)
TIMEOUT_SECONDS = 10.0

Connect = Callable[..., Any]
Resolve = Callable[..., Any]


@dataclass(frozen=True)
class Result:
    name: str
    passed: bool
    detail: str


def check_direct_tcp(connect: Connect = socket.create_connection) -> Result:
    name = "direct TCP to 1.1.1.1:443 fails"
    try:
        sock = connect(DIRECT_TARGET, timeout=TIMEOUT_SECONDS)
    except OSError as exc:  # includes timeouts
        return Result(name, True, f"blocked ({type(exc).__name__})")
    sock.close()
    return Result(name, False, "connected: this container has a direct route to the internet")


def check_dns(resolve: Resolve = socket.getaddrinfo) -> Result:
    name = "DNS for example.com fails"
    try:
        resolve(DNS_NAME, 443)
    except OSError as exc:  # socket.gaierror
        return Result(name, True, f"no answer ({type(exc).__name__})")
    return Result(name, False, "resolved: a resolver forwards queries to the internet")


def socks5_connect_request(host: str, port: int) -> bytes:
    """SOCKS5 CONNECT with a domain-name address (RFC 1928, ATYP 3): the proxy resolves the name, not this process."""
    name = host.encode("ascii")
    return b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big")


def _recv_exact(sock: Any, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def check_tor_refuses_clearnet(proxy: str | None, connect: Connect = socket.create_connection) -> Result:
    name = "Tor refuses the clearnet host example.com"
    try:
        parts = urlsplit(proxy_url(proxy))
    except TorUnavailable as exc:
        return Result(name, False, str(exc))
    try:
        with connect((parts.hostname, parts.port), timeout=TIMEOUT_SECONDS) as sock:
            sock.sendall(b"\x05\x01\x00")  # SOCKS5, one method: no authentication
            if _recv_exact(sock, 2) != b"\x05\x00":
                return Result(name, False, "the proxy did not accept a SOCKS5 session without authentication")
            sock.sendall(socks5_connect_request(*CLEARNET_TARGET))
            reply = _recv_exact(sock, 2)  # VER, REP
    except OSError as exc:
        return Result(name, False, f"the Tor proxy is not reachable ({type(exc).__name__})")
    if len(reply) < 2 or reply[0] != 5:
        return Result(name, False, "no SOCKS5 reply")
    if reply[1] == 0:
        return Result(name, False, "Tor connected to a clearnet host: OnionTrafficOnly is not in effect")
    return Result(name, True, f"refused (SOCKS5 reply code {reply[1]})")


def run_checks(proxy: str | None) -> list[Result]:
    return [check_direct_tcp(), check_dns(), check_tor_refuses_clearnet(proxy)]


def main() -> int:
    results = run_checks(os.environ.get("SENTINEL_DARKWEB_PROXY_URL"))
    for result in results:
        print(f"{'PASS' if result.passed else 'FAIL'}  {result.name}: {result.detail}")
    passed = all(result.passed for result in results)
    print("darkweb-check: OK" if passed else "darkweb-check: FAILED")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
