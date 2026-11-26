"""Alert lifecycle: status transitions, assignment and analyst edits.

| From                                  | To                                                         |
|---------------------------------------|------------------------------------------------------------|
| new                                   | acknowledged, in_progress, resolved, false_positive, suppressed |
| acknowledged                          | in_progress, resolved, false_positive, suppressed          |
| in_progress                           | resolved, false_positive, suppressed                       |
| resolved, false_positive, suppressed  | new (reopen)                                               |

* ``resolved_at`` is set when an alert enters a closed status and cleared when it is reopened.
* Reopening is refused (409) while another open alert tracks the same fingerprint (the engine created a
  fresh alert after this one was closed); ``uq_alerts_open_fingerprint`` allows only one.
* Every change is audited (``alert.transition``, ``alert.assign``, ``alert.update`` with the diff) in the
  caller's transaction, and ``alert.updated`` (AlertSummary) is pushed only after it commits.
* No-op assignments and updates are neither audited nor pushed. Callers commit.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting import attack, realtime
from app.alerting.queries import load_summary
from app.api.errors import ApiError
from app.core import audit
from app.models import Alert, User, utcnow
from app.models.alerting import OPEN_ALERT_STATUSES
from app.security.rbac import Principal

CLOSED_STATUSES = frozenset({"resolved", "false_positive", "suppressed"})
TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"acknowledged", "in_progress", "resolved", "false_positive", "suppressed"}),
    "acknowledged": frozenset({"in_progress", "resolved", "false_positive", "suppressed"}),
    "in_progress": frozenset({"resolved", "false_positive", "suppressed"}),
    **{status: frozenset({"new"}) for status in CLOSED_STATUSES},
}
TAG_RE = re.compile(r"[a-z0-9:._-]{1,64}")
MAX_TAGS = 50


def can_transition(src: str, dst: str) -> bool:
    return dst in TRANSITIONS.get(src, frozenset())


def _invalid(details: list[dict[str, Any]]) -> ApiError:
    return ApiError(422, "validation_error", "Request validation failed", details=details)


async def _push(session: AsyncSession, alert: Alert) -> None:
    await session.flush()
    summary = await load_summary(session, alert.id)
    if summary is not None:
        realtime.publish_after_commit(session, "alert.updated", summary.realtime())


async def transition(session: AsyncSession, alert: Alert, to: str, *, actor: Principal, note: str | None) -> Alert:
    source = alert.status
    if not can_transition(source, to):
        raise ApiError(409, "invalid_transition", f"An alert cannot move from {source} to {to}")
    if to == "new":
        other = await session.scalar(
            select(Alert.id)
            .where(Alert.fingerprint == alert.fingerprint, Alert.status.in_(OPEN_ALERT_STATUSES), Alert.id != alert.id)
            .limit(1)
        )
        if other is not None:
            raise ApiError(
                409, "conflict", "Another open alert already tracks this finding", details={"open_alert_id": str(other)}
            )
    alert.status = to
    alert.resolved_at = utcnow() if to in CLOSED_STATUSES else None
    await audit.record(
        session,
        action="alert.transition",
        actor=actor,
        target_type="alert",
        target_id=str(alert.id),
        details={"from": source, "to": to, "note": note},
    )
    await _push(session, alert)
    return alert


async def assign(session: AsyncSession, alert: Alert, assignee_id: uuid.UUID | None, *, actor: Principal) -> Alert:
    if assignee_id is not None:
        active = await session.scalar(select(User.is_active).where(User.id == assignee_id))
        if not active:
            raise _invalid(
                [{"loc": ["body", "assignee_id"], "msg": "unknown or inactive user", "type": "unknown_user"}]
            )
    previous = alert.assignee_id
    if previous == assignee_id:
        return alert
    alert.assignee_id = assignee_id
    await audit.record(
        session,
        action="alert.assign",
        actor=actor,
        target_type="alert",
        target_id=str(alert.id),
        details={"from": str(previous) if previous else None, "to": str(assignee_id) if assignee_id else None},
    )
    await _push(session, alert)
    return alert


def normalize_tags(tags: list[str]) -> list[str]:
    """Lowercase, trim and de-duplicate; every tag must match ``[a-z0-9:._-]{1,64}`` and at most 50 tags."""
    if len(tags) > MAX_TAGS:
        raise _invalid([{"loc": ["body", "tags"], "msg": f"at most {MAX_TAGS} tags", "type": "too_many_tags"}])
    out: list[str] = []
    for i, raw in enumerate(tags):
        tag = raw.strip().lower() if isinstance(raw, str) else ""
        if not TAG_RE.fullmatch(tag):
            raise _invalid(
                [
                    {
                        "loc": ["body", "tags", str(i)],
                        "msg": "tags are 1-64 characters of a-z, 0-9, ':', '.', '_' or '-'",
                        "type": "invalid_tag",
                    }
                ]
            )
        if tag not in out:
            out.append(tag)
    return out


async def validate_techniques(session: AsyncSession, ids: list[str], loc: tuple[str, ...]) -> list[str]:
    """De-duplicated ids, or 422 naming every malformed/unknown id by its input index."""
    unknown = set(await attack.unknown_techniques(session, ids))
    if unknown:
        raise _invalid(
            [
                {"loc": [*loc, str(i)], "msg": "unknown ATT&CK technique", "type": "unknown_technique"}
                for i, technique in enumerate(ids)
                if technique in unknown
            ]
        )
    return list(dict.fromkeys(ids))


async def update(
    session: AsyncSession,
    alert: Alert,
    *,
    tags: list[str] | None,
    attack_techniques: list[str] | None,
    actor: Principal,
) -> Alert:
    changes: dict[str, dict[str, list[str]]] = {}
    if tags is not None:
        new_tags = normalize_tags(tags)
        if new_tags != list(alert.tags or []):
            changes["tags"] = {"from": list(alert.tags or []), "to": new_tags}
    if attack_techniques is not None:
        techniques = await validate_techniques(session, attack_techniques, ("body", "attack_techniques"))
        if techniques != list(alert.attack_techniques or []):
            changes["attack_techniques"] = {"from": list(alert.attack_techniques or []), "to": techniques}
    if not changes:
        return alert
    for field, diff in changes.items():
        setattr(alert, field, diff["to"])
    await audit.record(
        session,
        action="alert.update",
        actor=actor,
        target_type="alert",
        target_id=str(alert.id),
        details={"changes": changes},
    )
    await _push(session, alert)
    return alert
