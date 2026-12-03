"""Alert lifecycle: status transitions, assignment and tag/technique edits (audited, pushed after commit)."""

from __future__ import annotations

import itertools
import uuid

import pytest
from sqlalchemy import select

from app.alerting import lifecycle
from app.api.errors import ApiError
from app.core import events
from app.models import AuditLog, User
from app.models.alerting import ALERT_STATUSES
from app.security.rbac import Principal
from tests.helpers.alerting_factories import seed_attack_catalogue
from tests.helpers.factories import make_alert

ALLOWED = {
    ("new", "acknowledged"),
    ("new", "in_progress"),
    ("new", "resolved"),
    ("new", "false_positive"),
    ("new", "suppressed"),
    ("acknowledged", "in_progress"),
    ("acknowledged", "resolved"),
    ("acknowledged", "false_positive"),
    ("acknowledged", "suppressed"),
    ("in_progress", "resolved"),
    ("in_progress", "false_positive"),
    ("in_progress", "suppressed"),
    ("resolved", "new"),
    ("false_positive", "new"),
    ("suppressed", "new"),
}


@pytest.mark.parametrize(("src", "dst"), list(itertools.product(ALERT_STATUSES, repeat=2)))
def test_transition_table(src, dst):
    assert lifecycle.can_transition(src, dst) is ((src, dst) in ALLOWED)


@pytest.fixture
def published(monkeypatch):
    sent: list[tuple[str, dict]] = []

    async def record(event_type, data):
        sent.append((event_type, data))

    monkeypatch.setattr(events, "publish_realtime", record)
    return sent


async def make_user(session, **kw) -> User:
    values = {"issuer": "https://idp.test/realms/sentinel", "subject": str(uuid.uuid4()), "display_name": "Ana Lyst"}
    values.update(kw)
    user = User(**values)
    session.add(user)
    await session.flush()
    return user


@pytest.fixture
async def actor(session) -> Principal:
    user = await make_user(session, display_name="SOC Analyst")
    await session.commit()
    return Principal.for_user(
        user_id=user.id, subject=user.subject, display="SOC Analyst", roles=["analyst"], session_id=None
    )


async def audit_rows(session, action):
    return list(
        (await session.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))).scalars()
    )


# --------------------------------------------------------------------------- transitions


async def test_transition_records_audit_and_pushes_after_commit(session, actor, published):
    alert = await make_alert(session)
    await lifecycle.transition(session, alert, "acknowledged", actor=actor, note="looking into it")
    assert alert.status == "acknowledged"
    assert published == []
    await session.commit()
    ((kind, data),) = published
    assert (kind, data["id"], data["status"]) == ("alert.updated", str(alert.id), "acknowledged")
    (entry,) = await audit_rows(session, "alert.transition")
    assert (entry.actor_type, entry.actor_id, entry.target_type, entry.target_id) == (
        "user",
        str(actor.user_id),
        "alert",
        str(alert.id),
    )
    assert entry.details == {"from": "new", "to": "acknowledged", "note": "looking into it"}


async def test_closing_sets_and_reopening_clears_resolved_at(session, actor):
    alert = await make_alert(session, status="in_progress")
    await lifecycle.transition(session, alert, "false_positive", actor=actor, note=None)
    assert alert.resolved_at is not None
    await lifecycle.transition(session, alert, "new", actor=actor, note="reopened after new evidence")
    assert (alert.status, alert.resolved_at) == ("new", None)


async def test_forbidden_transition_is_a_conflict(session, actor):
    alert = await make_alert(session, status="resolved")
    with pytest.raises(ApiError) as err:
        await lifecycle.transition(session, alert, "acknowledged", actor=actor, note=None)
    assert (err.value.status_code, err.value.code) == (409, "invalid_transition")
    assert alert.status == "resolved"


async def test_reopen_is_refused_while_another_alert_for_the_same_finding_is_open(session, actor):
    closed = await make_alert(session, status="resolved", fingerprint="f" * 64)
    other = await make_alert(session, status="new", fingerprint="f" * 64)
    with pytest.raises(ApiError) as err:
        await lifecycle.transition(session, closed, "new", actor=actor, note=None)
    assert (err.value.status_code, err.value.code) == (409, "conflict")
    assert err.value.details == {"open_alert_id": str(other.id)}


# --------------------------------------------------------------------------- assignment


async def test_assign_and_unassign(session, actor, published):
    alert = await make_alert(session)
    analyst = await make_user(session, display_name="Night Shift")
    await lifecycle.assign(session, alert, analyst.id, actor=actor)
    assert alert.assignee_id == analyst.id
    await session.commit()
    assert published[-1][1]["assignee"] == {"id": str(analyst.id), "display_name": "Night Shift"}
    await lifecycle.assign(session, alert, None, actor=actor)
    await session.commit()
    assert alert.assignee_id is None
    entries = await audit_rows(session, "alert.assign")
    assert [e.details for e in entries] == [
        {"from": None, "to": str(analyst.id)},
        {"from": str(analyst.id), "to": None},
    ]


@pytest.mark.parametrize("active", [None, False])
async def test_assignee_must_be_an_existing_active_user(session, actor, active):
    alert = await make_alert(session)
    assignee = uuid.uuid4() if active is None else (await make_user(session, is_active=False)).id
    with pytest.raises(ApiError) as err:
        await lifecycle.assign(session, alert, assignee, actor=actor)
    assert err.value.status_code == 422
    assert err.value.details[0]["loc"] == ["body", "assignee_id"]
    assert alert.assignee_id is None


# --------------------------------------------------------------------------- tags + techniques


async def test_update_normalizes_tags_and_audits_the_diff(session, actor, published):
    alert = await make_alert(session, tags=["triage"])
    await lifecycle.update(
        session, alert, tags=[" Phishing ", "apt:fin7", "phishing"], attack_techniques=None, actor=actor
    )
    assert alert.tags == ["phishing", "apt:fin7"]
    await session.commit()
    (entry,) = await audit_rows(session, "alert.update")
    assert entry.details == {"changes": {"tags": {"from": ["triage"], "to": ["phishing", "apt:fin7"]}}}
    assert published[-1][1]["tags"] == ["phishing", "apt:fin7"]


async def test_unchanged_update_is_not_audited(session, actor, published):
    alert = await make_alert(session, tags=["triage"])
    await lifecycle.update(session, alert, tags=["triage"], attack_techniques=None, actor=actor)
    await session.commit()
    assert await audit_rows(session, "alert.update") == []
    assert published == []


@pytest.mark.parametrize(
    ("tags", "loc"),
    [
        (["ok", "bad tag"], ["body", "tags", "1"]),
        (["x" * 65], ["body", "tags", "0"]),
        ([""], ["body", "tags", "0"]),
        (["drop;table"], ["body", "tags", "0"]),
        ([f"t{i}" for i in range(51)], ["body", "tags"]),
    ],
)
async def test_invalid_tags_are_rejected_with_locations(session, actor, tags, loc):
    alert = await make_alert(session)
    with pytest.raises(ApiError) as err:
        await lifecycle.update(session, alert, tags=tags, attack_techniques=None, actor=actor)
    assert err.value.status_code == 422
    assert err.value.details[0]["loc"] == loc


async def test_techniques_are_validated(session, actor):
    alert = await make_alert(session)
    with pytest.raises(ApiError) as err:
        await lifecycle.update(session, alert, tags=None, attack_techniques=["T1190", "TA0001"], actor=actor)
    assert err.value.details == [
        {"loc": ["body", "attack_techniques", "1"], "msg": "unknown ATT&CK technique", "type": "unknown_technique"}
    ]
    await seed_attack_catalogue(session)
    with pytest.raises(ApiError):
        await lifecycle.update(session, alert, tags=None, attack_techniques=["T1190", "T1133"], actor=actor)
    await lifecycle.update(session, alert, tags=None, attack_techniques=["T1190", "T1566", "T1190"], actor=actor)
    assert alert.attack_techniques == ["T1190", "T1566"]
