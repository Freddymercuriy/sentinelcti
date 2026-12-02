"""``FakeTor``: a local SOCKS5 server that answers like Tor in front of one fake onion web server (tests only).

No Tor, no network: it listens on 127.0.0.1 and serves ``pages`` over plain HTTP/1.1 after the SOCKS5 handshake.
"""

import asyncio
import contextlib
import socket


def html(body: str | bytes, **headers: str) -> tuple[int, dict[str, str], bytes]:
    data = body.encode() if isinstance(body, str) else body
    return 200, {"content-type": "text/html; charset=utf-8", "content-length": str(len(data)), **headers}, data


class FakeTor:
    """SOCKS5 (no auth) on 127.0.0.1, then plain HTTP/1.1 from ``pages`` ({path: (status, headers, body)}).

    A response without content-length is sent with ``connection: close`` and its body ends with the connection.
    ``connect_reply`` != 0 answers every CONNECT with that SOCKS5 error code, as Tor does for an unreachable service
    (4) or a refused clearnet host.
    """

    def __init__(self, connect_reply: int = 0) -> None:
        self.connect_reply = connect_reply
        self.pages: dict[str, tuple[int, dict[str, str], bytes]] = {}
        self.connects: list[tuple[int, str, int]] = []  # (SOCKS address type, host, port)
        self.requests: list[tuple[str, dict[str, str]]] = []  # (request line, lower-cased headers)
        self._writers: set[asyncio.StreamWriter] = set()
        self.port = 0

    @property
    def url(self) -> str:
        return f"socks5h://127.0.0.1:{self.port}"

    async def start(self) -> "FakeTor":
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def close(self) -> None:
        self.server.close()
        for writer in list(self._writers):
            writer.close()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self.server.wait_closed(), 5)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writers.add(writer)
        try:
            _, count = await reader.readexactly(2)
            await reader.readexactly(count)
            writer.write(b"\x05\x00")
            _, _, _, atyp = await reader.readexactly(4)
            if atyp == 3:
                host = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
            elif atyp == 1:
                host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
            else:
                host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
            port = int.from_bytes(await reader.readexactly(2), "big")
            self.connects.append((atyp, host, port))
            writer.write(bytes([5, self.connect_reply, 0, 1, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
            while self.connect_reply == 0:
                head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
                headers = {
                    name.strip().lower(): value.strip()
                    for name, _, value in (line.partition(":") for line in head[1:] if ":" in line)
                }
                self.requests.append((head[0], headers))
                page = self.pages.get(head[0].split(" ")[1])
                status, extra, body = page or (404, {"content-type": "text/html", "content-length": "1"}, b"-")
                keep = "content-length" in extra
                lines = [f"HTTP/1.1 {status} X", *(f"{k}: {v}" for k, v in extra.items())]
                if not keep:
                    lines.append("connection: close")
                writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
                await writer.drain()
                if not keep:
                    break
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
            pass
        finally:
            self._writers.discard(writer)
            writer.close()


def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
