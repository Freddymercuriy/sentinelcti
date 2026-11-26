"""Realtime messages are published only after the ROOT transaction commits (never on SAVEPOINT release)."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import text

from app.alerting import realtime
from app.core import events


@pytest.fixture
def published(monkeypatch):
    sent: list[tuple[str, dict]] = []

    async def record(event_type, data):
        sent.append((event_type, data))

    monkeypatch.setattr(events, "publish_realtime", record)
    return sent


async def test_nothing_is_published_before_commit(session, published):
    await session.execute(text("SELECT 1"))
    realtime.publish_after_commit(session, "alert.created", {"id": "a1"})
    assert published == []
    await session.commit()
    assert published == [("alert.created", {"id": "a1"})]


async def test_messages_are_published_once_in_order(session, published):
    realtime.publish_after_commit(session, "alert.created", {"id": "a1"})
    realtime.publish_after_commit(session, "alert.updated", {"id": "a1"})
    await session.commit()
    await session.commit()
    assert [m[0] for m in published] == ["alert.created", "alert.updated"]


async def test_rollback_discards(session, published):
    await session.execute(text("SELECT 1"))
    realtime.publish_after_commit(session, "alert.created", {"id": "a1"})
    await session.rollback()
    await session.commit()
    assert published == []


async def test_savepoint_release_does_not_publish_until_the_outer_commit(session, published):
    await session.execute(text("SELECT 1"))
    async with session.begin_nested():
        realtime.publish_after_commit(session, "alert.created", {"id": "a1"})
    assert published == []  # SQLAlchemy fires after_commit on RELEASE SAVEPOINT too
    await session.commit()
    assert published == [("alert.created", {"id": "a1"})]


async def test_savepoint_rollback_discards_only_its_own_messages(session, published):
    await session.execute(text("SELECT 1"))
    realtime.publish_after_commit(session, "alert.updated", {"id": "outer"})
    with pytest.raises(RuntimeError):
        async with session.begin_nested():
            realtime.publish_after_commit(session, "alert.created", {"id": "inner"})
            async with session.begin_nested():
                realtime.publish_after_commit(session, "alert.created", {"id": "innermost"})
            raise RuntimeError("handler failed")
    await session.commit()
    assert published == [("alert.updated", {"id": "outer"})]


async def test_outer_rollback_discards_messages_from_released_savepoints(session, published):
    await session.execute(text("SELECT 1"))
    async with session.begin_nested():
        realtime.publish_after_commit(session, "alert.created", {"id": "a1"})
    await session.rollback()
    await session.commit()
    assert published == []


async def test_dispatcher_publishes_after_its_commit_and_drops_failed_handlers(session, sessionmaker, published):
    registry = events.HandlerRegistry()
    seen_before_commit: list[int] = []

    @registry.on("ioc.created")
    async def good(s, ev):
        realtime.publish_after_commit(s, "alert.created", {"event": ev.entity_id})
        seen_before_commit.append(len(published))

    @registry.on("ioc.created")
    async def bad(s, ev):
        realtime.publish_after_commit(s, "alert.created", {"event": "doomed"})
        raise RuntimeError("boom")

    await events.emit(session, "ioc.created", entity_type="ioc", entity_id="x1", payload={})
    await session.commit()
    await events.dispatch_pending(sessionmaker, registry=registry)
    assert seen_before_commit == [0]
    assert published == [("alert.created", {"event": "x1"})]


async def test_end_to_end_through_redis_pubsub(session, fake_redis):
    pubsub = fake_redis.pubsub()
    await pubsub.subscribe(events.REALTIME_CHANNEL)
    await pubsub.get_message(timeout=0.1)  # subscribe confirmation
    await session.execute(text("SELECT 1"))
    realtime.publish_after_commit(session, "alert.created", {"id": "a1", "severity": "high"})
    await session.commit()
    message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
    assert message is not None
    assert json.loads(message["data"]) == {"type": "alert.created", "data": {"id": "a1", "severity": "high"}}
    await pubsub.aclose()
