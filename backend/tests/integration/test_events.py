import asyncio

from sqlalchemy import select, text

from app.core import events
from app.models import EventOutbox


async def test_emit_is_transactional(session):
    await events.emit(session, "ioc.created", entity_type="ioc", entity_id="x", payload={"value": "a.example"})
    await session.rollback()
    assert (await session.execute(select(EventOutbox))).scalars().all() == []
    await events.emit(session, "ioc.created", entity_type="ioc", entity_id="x", payload={"value": "a.example"})
    await session.commit()
    ev = (await session.execute(select(EventOutbox))).scalar_one()
    assert ev.status == "pending"
    assert ev.payload == {"value": "a.example"}


async def test_payload_is_made_json_safe(session):
    import datetime as dt
    import uuid

    uid = uuid.uuid4()
    when = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC)
    await events.emit(session, "x.y", entity_type="t", entity_id=uid, payload={"id": uid, "at": when})
    await session.commit()
    ev = (await session.execute(select(EventOutbox))).scalar_one()
    assert ev.entity_id == str(uid)
    assert ev.payload == {"id": str(uid), "at": "2026-01-02T03:04:05+00:00"}


async def test_dispatch_runs_matching_handlers_and_marks_events_done(session, sessionmaker):
    registry = events.HandlerRegistry()
    seen = []

    @registry.on("ioc.*")
    async def handle(s, ev):
        seen.append(ev.event_type)

    await events.emit(session, "ioc.created", entity_type="ioc", entity_id="1", payload={})
    await events.emit(session, "vuln.created", entity_type="vulnerability", entity_id="CVE-1", payload={})
    await session.commit()

    assert await events.dispatch_pending(sessionmaker, registry=registry) == 2
    assert seen == ["ioc.created"]
    statuses = (await session.execute(select(EventOutbox.status))).scalars().all()
    assert statuses == ["done", "done"]


async def test_failing_handler_is_retried_with_backoff_then_parked(session, sessionmaker):
    registry = events.HandlerRegistry()

    @registry.on("*")
    async def boom(s, ev):
        raise RuntimeError("downstream unavailable")

    await events.emit(session, "ioc.created", entity_type="ioc", entity_id="1", payload={})
    await session.commit()

    await events.dispatch_pending(sessionmaker, registry=registry, max_attempts=3)
    ev = (await session.execute(select(EventOutbox))).scalar_one()
    await session.refresh(ev)
    assert (ev.status, ev.attempts) == ("pending", 1)
    assert "downstream unavailable" in ev.last_error
    # not due yet: backoff keeps it out of the next batch
    assert await events.dispatch_pending(sessionmaker, registry=registry, max_attempts=3) == 0

    for _ in range(2):
        await session.execute(text("UPDATE event_outbox SET available_at = now() - interval '1 second'"))
        await session.commit()
        await events.dispatch_pending(sessionmaker, registry=registry, max_attempts=3)
    await session.refresh(ev)
    assert (ev.status, ev.attempts) == ("parked", 3)


async def test_one_failing_event_does_not_block_others(session, sessionmaker):
    registry = events.HandlerRegistry()

    @registry.on("*")
    async def picky(s, ev):
        if ev.entity_id == "bad":
            raise ValueError("bad event")

    await events.emit(session, "ioc.created", entity_type="ioc", entity_id="bad", payload={})
    await events.emit(session, "ioc.created", entity_type="ioc", entity_id="good", payload={})
    await session.commit()
    await events.dispatch_pending(sessionmaker, registry=registry)
    rows = {e.entity_id: e.status for e in (await session.execute(select(EventOutbox))).scalars()}
    assert rows == {"bad": "pending", "good": "done"}


async def test_handler_side_effects_roll_back_on_failure(session, sessionmaker):
    from app.models import Integration

    registry = events.HandlerRegistry()

    @registry.on("*")
    async def half_done(s, ev):
        s.add(Integration(kind="nvd", name="should-not-exist"))
        await s.flush()
        raise RuntimeError("fail after write")

    await events.emit(session, "x.y", entity_type="t", entity_id="1", payload={})
    await session.commit()
    await events.dispatch_pending(sessionmaker, registry=registry)
    assert (await session.execute(select(Integration))).scalars().all() == []


async def test_concurrent_dispatchers_process_each_event_once(session, sessionmaker):
    registry = events.HandlerRegistry()
    handled: list[str] = []

    @registry.on("*")
    async def slow(s, ev):
        await asyncio.sleep(0.01)
        handled.append(ev.entity_id)

    for i in range(20):
        await events.emit(session, "ioc.created", entity_type="ioc", entity_id=str(i), payload={})
    await session.commit()
    await asyncio.gather(
        events.dispatch_pending(sessionmaker, registry=registry, batch_size=5),
        events.dispatch_pending(sessionmaker, registry=registry, batch_size=5),
        events.dispatch_pending(sessionmaker, registry=registry, batch_size=5),
    )
    while await events.dispatch_pending(sessionmaker, registry=registry, batch_size=5):
        pass
    assert sorted(handled, key=int) == [str(i) for i in range(20)]
