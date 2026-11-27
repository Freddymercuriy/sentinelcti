"""Exposure state machine: allowed moves, extra permissions, closed_at, audited transitions, risk expiry."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from app.api.errors import ApiError
from app.exposure import workflow
from app.models import AuditLog, Exposure
from app.security.rbac import Principal
from tests.helpers.exposure_factories import monitored_domain, seed_catalog
from tests.helpers.factories import make_exposure

NOW = dt.datetime.now(dt.UTC)

ALLOWED = [
    ("new", "triaged"),
    ("new", "false_positive"),
    ("triaged", "accepted_risk"),
    ("triaged", "false_positive"),
    ("reset_requested", "reset_completed"),
    ("reset_requested", "triaged"),
    ("reset_completed", "closed"),
    ("accepted_risk", "triaged"),
    ("accepted_risk", "closed"),
    ("false_positive", "triaged"),
]
FORBIDDEN = [
    ("new", "closed"),
    ("new", "accepted_risk"),
    ("new", "reset_completed"),
    ("triaged", "closed"),
    ("triaged", "new"),
    ("reset_completed", "triaged"),
    ("closed", "triaged"),
    ("closed", "new"),
    ("false_positive", "closed"),
]


def principal(role: str) -> Principal:
    return Principal.for_user(
        user_id=uuid.uuid4(), subject=f"{role}-sub", display=f"{role}@corp.example.com", roles=[role], session_id=None
    )


ADMIN, ANALYST = principal("admin"), principal("analyst")


async def exposure_in(session, status: str, **kw) -> Exposure:
    """An exposure of ``jane.doe@<fresh domain>`` in the Adobe breach, in ``status``."""
    asset = await monitored_domain(session, value=f"{uuid.uuid4().hex[:8]}.example.com")
    (breach,) = await seed_catalog(session, ["Adobe"])
    if status == "accepted_risk":
        kw.setdefault("accepted_until", NOW + dt.timedelta(days=30))
    exposure = await make_exposure(
        session, asset=asset, breach=breach, email=f"jane.doe@{asset.value}", status=status, **kw
    )
    await session.commit()
    return exposure


async def audit_rows(session, exposure_id) -> list[AuditLog]:
    stmt = select(AuditLog).where(AuditLog.target_type == "exposure", AuditLog.target_id == str(exposure_id))
    return list((await session.execute(stmt.order_by(AuditLog.id))).scalars())


@pytest.mark.parametrize(("source", "target"), ALLOWED)
async def test_allowed_transitions(session, source, target):
    exposure = await exposure_in(session, source)
    extra = {"accepted_until": NOW + dt.timedelta(days=90)} if target == "accepted_risk" else {}

    await workflow.transition(session, exposure, to=target, actor=ADMIN, note="checked", **extra)
    await session.commit()

    stored = await session.get(Exposure, exposure.id, populate_existing=True)
    assert stored.status == target
    (row,) = await audit_rows(session, exposure.id)
    assert (row.action, row.actor_id, row.outcome) == ("exposure.transition", str(ADMIN.user_id), "success")
    assert {k: v for k, v in row.details.items() if k != "accepted_until"} == {
        "from": source,
        "to": target,
        "note": "checked",
        "email_masked": exposure.email_masked,
    }
    assert exposure.email_masked.startswith("j***@")


@pytest.mark.parametrize(("source", "target"), FORBIDDEN)
async def test_other_moves_are_conflicts(session, source, target):
    exposure = await exposure_in(session, source)

    with pytest.raises(ApiError) as caught:
        await workflow.transition(session, exposure, to=target, actor=ADMIN)

    assert (caught.value.status_code, caught.value.code) == (409, "invalid_transition")
    assert exposure.status == source
    assert await audit_rows(session, exposure.id) == []


async def test_reset_requested_only_through_the_reset_workflow(session):
    exposure = await exposure_in(session, "triaged")

    with pytest.raises(ApiError) as caught:
        await workflow.transition(session, exposure, to="reset_requested", actor=ANALYST)

    assert (caught.value.status_code, caught.value.code) == (409, "use_reset")
    assert exposure.status == "triaged"


async def test_closed_at_is_set_on_closed_and_false_positive_and_cleared_on_reopen(session):
    exposure = await exposure_in(session, "new")

    await workflow.transition(session, exposure, to="false_positive", actor=ANALYST)
    assert exposure.closed_at is not None
    await workflow.transition(session, exposure, to="triaged", actor=ADMIN)
    assert exposure.closed_at is None

    done = await exposure_in(session, "reset_completed")
    await workflow.transition(session, done, to="closed", actor=ANALYST)
    assert done.closed_at is not None


async def test_reopening_a_false_positive_is_admin_only(session):
    exposure = await exposure_in(session, "false_positive")

    with pytest.raises(ApiError) as caught:
        await workflow.transition(session, exposure, to="triaged", actor=ANALYST)

    assert (caught.value.status_code, caught.value.code) == (403, "forbidden")
    assert exposure.status == "false_positive"


async def test_accepting_risk_needs_the_accept_risk_permission(session):
    exposure = await exposure_in(session, "triaged")

    with pytest.raises(ApiError) as caught:
        await workflow.transition(
            session, exposure, to="accepted_risk", actor=ANALYST, accepted_until=NOW + dt.timedelta(days=10)
        )

    assert (caught.value.status_code, caught.value.code) == (403, "forbidden")


@pytest.mark.parametrize(
    "until",
    [None, NOW - dt.timedelta(minutes=1), NOW + dt.timedelta(days=366), dt.datetime(2030, 1, 1)],
    ids=["missing", "past", "over-a-year", "naive"],
)
async def test_accepted_until_must_be_within_the_next_year(session, until):
    exposure = await exposure_in(session, "triaged")

    with pytest.raises(ApiError) as caught:
        await workflow.transition(session, exposure, to="accepted_risk", actor=ADMIN, accepted_until=until)

    assert (caught.value.status_code, caught.value.code) == (422, "validation_error")
    assert exposure.status == "triaged"


async def test_accepted_risk_stores_the_horizon(session):
    exposure = await exposure_in(session, "triaged")
    until = NOW + dt.timedelta(days=365) - dt.timedelta(minutes=1)

    await workflow.transition(session, exposure, to="accepted_risk", actor=ADMIN, accepted_until=until)
    await session.commit()

    stored = await session.get(Exposure, exposure.id, populate_existing=True)
    assert (stored.status, stored.accepted_until) == ("accepted_risk", until)
    (row,) = await audit_rows(session, exposure.id)
    assert row.details["accepted_until"] == until.isoformat()


async def test_emails_typed_into_notes_are_masked_in_the_audit_log(session):
    exposure = await exposure_in(session, "new")

    await workflow.transition(
        session, exposure, to="triaged", actor=ANALYST, note="Called Jane.Doe@corp.example.com, cc it@corp.example.com"
    )
    await session.commit()

    (row,) = await audit_rows(session, exposure.id)
    assert row.details["note"] == "Called J***@corp.example.com, cc i***@corp.example.com"


async def test_expired_risk_acceptances_return_to_triage_as_system(session):
    expired = await exposure_in(session, "accepted_risk", accepted_until=NOW + dt.timedelta(days=1))
    current = await exposure_in(session, "accepted_risk", accepted_until=NOW + dt.timedelta(days=30))

    moved = await workflow.expire_accepted_risk(session, now=NOW + dt.timedelta(days=2))

    assert moved == 1
    assert (await session.get(Exposure, expired.id, populate_existing=True)).status == "triaged"
    assert (await session.get(Exposure, current.id, populate_existing=True)).status == "accepted_risk"
    (row,) = await audit_rows(session, expired.id)
    assert (row.action, row.actor_type, row.actor_display) == ("exposure.transition", "system", "scheduler")
    assert row.details["from"] == "accepted_risk"
    assert row.details["to"] == "triaged"
    assert row.details["note"] == "risk acceptance expired"
