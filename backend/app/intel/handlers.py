"""Outbox handlers of the intel module (auto-discovered by ``app.core.events.load_handlers``).

``ioc.created`` / ``ioc.updated`` -> mirror the IOC from Postgres into the derived OpenSearch index. The handler
reads the row at delivery time (not the payload), so replays and out-of-order deliveries converge on the current
state; an IOC that no longer exists is deleted from the index. It is a no-op while OpenSearch is disabled
(``settings.opensearch_url`` empty). Failures propagate so the outbox retries with backoff. Handlers run inside
the dispatcher's transaction and never commit.
"""

from __future__ import annotations

import logging
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import on
from app.intel import opensearch
from app.models import EventOutbox

logger = logging.getLogger(__name__)


def _ioc_id(event: EventOutbox) -> uuid.UUID | None:
    raw = (event.payload or {}).get("ioc_id") or event.entity_id
    try:
        return uuid.UUID(str(raw))
    except ValueError:
        return None


@on("ioc.created")
@on("ioc.updated")
async def index_ioc(session: AsyncSession, event: EventOutbox) -> None:
    client = opensearch.OpenSearchClient.from_settings()
    if client is None:
        return
    ioc_id = _ioc_id(event)
    if ioc_id is None:
        logger.warning("ioc event without a valid ioc id", extra={"event_id": event.id, "event_type": event.event_type})
        return
    async with client:
        await opensearch.index_iocs(session, client, [ioc_id])
