import asyncio
import uuid

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from app.core import audit
from app.models import AuditLog
from app.security.rbac import Principal, Role

GENESIS = b"\x00" * 32


async def _record(session, n=1):
    ids = [
        await audit.record(session, action=f"test.event{i}", actor_type="system", actor_id="pytest", details={"i": i})
        for i in range(n)
    ]
    await session.commit()
    return ids


async def test_entries_form_a_gapless_hash_chain(session):
    assert await _record(session, 3) == [1, 2, 3]
    rows = (await session.execute(select(AuditLog).order_by(AuditLog.id))).scalars().all()
    assert rows[0].prev_hash == GENESIS
    assert rows[1].prev_hash == rows[0].hash
    assert rows[2].prev_hash == rows[1].hash
    assert len({r.hash for r in rows}) == 3


@pytest.mark.parametrize(
    "statement", ["UPDATE audit_log SET action = 'tampered'", "DELETE FROM audit_log", "TRUNCATE audit_log"]
)
async def test_audit_log_is_append_only(session, statement):
    await _record(session, 1)
    with pytest.raises(DBAPIError, match="append-only"):
        await session.execute(text(statement))
    await session.rollback()


async def test_verify_passes_for_untampered_log(session):
    await _record(session, 5)
    result = await audit.verify_chain(session)
    assert result.ok
    assert result.checked == 5
    assert result.first_broken_id is None
    assert result.head_id == 5


async def _bypass_triggers(session, statement):
    await session.execute(text("SET session_replication_role = replica"))
    await session.execute(text(statement))
    await session.execute(text("SET session_replication_role = origin"))
    await session.commit()


async def test_verify_detects_a_modified_row(session):
    await _record(session, 3)
    await _bypass_triggers(session, """UPDATE audit_log SET details = '{"i": 99}' WHERE id = 2""")
    result = await audit.verify_chain(session)
    assert not result.ok
    assert result.first_broken_id == 2


async def test_verify_detects_a_deleted_row(session):
    await _record(session, 3)
    await _bypass_triggers(session, "DELETE FROM audit_log WHERE id = 2")
    result = await audit.verify_chain(session)
    assert not result.ok
    assert result.first_broken_id == 3


async def test_verify_detects_a_truncated_tail(session):
    await _record(session, 3)
    await _bypass_triggers(session, "DELETE FROM audit_log WHERE id = 3")
    result = await audit.verify_chain(session)
    assert not result.ok


async def test_concurrent_writers_keep_the_chain_linear(sessionmaker):
    async def write(i):
        async with sessionmaker() as s:
            await audit.record(s, action="concurrent.write", actor_type="system", actor_id=f"w{i}")
            await s.commit()

    await asyncio.gather(*(write(i) for i in range(25)))
    async with sessionmaker() as s:
        result = await audit.verify_chain(s)
        assert result.ok
        assert result.checked == 25


async def test_request_context_is_captured(session):
    with audit.request_context(ip="203.0.113.5", user_agent="pytest-agent", request_id="req-1"):
        await audit.record(session, action="ctx.test", actor_type="system", actor_id="pytest")
    await session.commit()
    row = (await session.execute(select(AuditLog))).scalar_one()
    assert str(row.ip) == "203.0.113.5"
    assert row.user_agent == "pytest-agent"
    assert row.request_id == "req-1"


async def test_sensitive_detail_keys_are_redacted(session):
    await audit.record(
        session,
        action="secret.test",
        actor_type="system",
        actor_id="pytest",
        details={"api_key": "abc", "nested": {"password": "pw", "ok": 1}, "token_count": 3, "items": [{"secret": "s"}]},
    )
    await session.commit()
    row = (await session.execute(select(AuditLog))).scalar_one()
    assert row.details == {
        "api_key": "[REDACTED]",
        "nested": {"password": "[REDACTED]", "ok": 1},
        "token_count": 3,
        "items": [{"secret": "[REDACTED]"}],
    }


async def test_independent_record_survives_caller_rollback(session):
    await audit.record_independent(action="auth.denied", actor_type="user", actor_id="u1", outcome="denied")
    await session.rollback()
    count = (await session.execute(select(func.count()).select_from(AuditLog))).scalar_one()
    assert count == 1


async def test_actor_is_taken_from_principal(session):
    uid = uuid.uuid4()
    principal = Principal.for_user(
        user_id=uid, subject="sub", display="Ann Analyst", roles={Role.analyst}, session_id="s"
    )
    await audit.record(session, action="principal.test", actor=principal)
    await session.commit()
    row = (await session.execute(select(AuditLog))).scalar_one()
    assert (row.actor_type, row.actor_id, row.actor_display) == ("user", str(uid), "Ann Analyst")
