"""Realtime dashboard feed (Module 7): ``GET /stream`` as server-sent events. See docs/API.md
"Dashboard and realtime stream".

Events: ``alert.created`` / ``alert.updated`` (data = AlertSummary), ``feed.run_finished``,
``exposure.detected``, relayed from Redis pub/sub by ``app.alerting.sse.event_stream`` with a ``: keepalive``
comment every 15 s. Streams are capped at ``sse.MAX_STREAM_SECONDS``; EventSource reconnects on its own and
each reconnect is authenticated again. No database session is held while streaming.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from app.alerting import sse
from app.core.redis import get_redis
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/stream", tags=["stream"])


@router.get(
    "",
    response_class=StreamingResponse,
    responses={200: {"description": "Server-sent events", "content": {"text/event-stream": {}}}},
)
async def stream(request: Request, _: Principal = Depends(require("dashboard:read"))) -> StreamingResponse:
    return StreamingResponse(
        sse.event_stream(
            get_redis(),
            is_disconnected=request.is_disconnected,
            keepalive_seconds=sse.KEEPALIVE_SECONDS,
            max_seconds=sse.MAX_STREAM_SECONDS,
        ),
        media_type="text/event-stream",
        headers=sse.SSE_HEADERS,
    )
