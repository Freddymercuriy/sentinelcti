"""``ollama-proxy``: a minimal HTTP forwarder in front of the host's Ollama (owner-approved design).

Ollama on the host listens on ``127.0.0.1:11434`` only, and its systemd unit must not change. This ASGI app runs
on the host network (compose service ``ollama-proxy``, profile ``llm``, ``network_mode: host``), binds
``${OLLAMA_PROXY_BIND:-172.17.0.1}:11434`` and forwards to ``OLLAMA_PROXY_UPSTREAM``
(default ``http://127.0.0.1:11434``). Containers reach it as ``host.docker.internal:11434`` (``host-gateway``).

Allowlist (exact method and path; query strings are dropped): ``POST /api/chat``, ``GET /api/tags``,
``GET /api/version``. Everything else answers 403, so containers cannot pull, delete, create, copy or push models.
Request bodies are capped at 6 MB (413; a vision request of image analysis carries a base64 PNG of at most 3 MB,
stage 5); only ``Content-Type`` is forwarded upstream; responses (including
streamed chat responses) are passed through chunk by chunk with their status and content type. An unreachable
upstream answers 502. Nothing is logged except the method, path and status (by uvicorn's access log).

Run: ``uvicorn app.regional.llm.gateway:app --host "$OLLAMA_PROXY_BIND" --port 11434``. The module imports nothing
from the rest of the application (no settings, database or secrets).
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

import httpx

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]

ALLOWED = frozenset({("POST", "/api/chat"), ("GET", "/api/tags"), ("GET", "/api/version")})
MAX_BODY_BYTES = 6 * 1024 * 1024  # stage 5 vision: a <= 3 MB PNG is ~4 MB as base64 (text calls stay far below)
DEFAULT_UPSTREAM = "http://127.0.0.1:11434"
UPSTREAM_TIMEOUT = httpx.Timeout(connect=10.0, read=600.0, write=60.0, pool=10.0)


async def _respond(send: Send, status: int, body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})


class Gateway:
    def __init__(self, upstream: str | None = None, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.upstream = (upstream or os.environ.get("OLLAMA_PROXY_UPSTREAM") or DEFAULT_UPSTREAM).rstrip("/")
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.upstream, timeout=UPSTREAM_TIMEOUT, trust_env=False, transport=self._transport
            )
        return self._client

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope["type"] != "http":
            return
        method, path = scope["method"].upper(), scope["path"]
        if (method, path) not in ALLOWED:
            await _respond(send, 403, b'{"error":"forbidden by ollama-proxy"}')
            return
        body = bytearray()
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message.get("body", b""))
            more = message.get("more_body", False)
            if len(body) > MAX_BODY_BYTES:
                await _respond(send, 413, b'{"error":"request body too large"}')
                return
        headers = {}
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-type":
                headers["content-type"] = value.decode("latin-1")
        try:
            request = self.client().build_request(method, path, content=bytes(body), headers=headers)
            upstream = await self.client().send(request, stream=True)
        except httpx.HTTPError:
            await _respond(send, 502, b'{"error":"upstream unavailable"}')
            return
        try:
            content_type = upstream.headers.get("content-type", "application/json").encode("latin-1")
            start = {"type": "http.response.start", "status": upstream.status_code}
            await send({**start, "headers": [(b"content-type", content_type)]})
            async for chunk in upstream.aiter_bytes():  # decoded: Content-Encoding is not forwarded
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b""})
        finally:
            await upstream.aclose()

    async def _lifespan(self, receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                if self._client is not None:
                    await self._client.aclose()
                await send({"type": "lifespan.shutdown.complete"})
                return


app = Gateway()
