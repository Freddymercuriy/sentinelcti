"""Exposure state machine (docs/API.md "Module 2"); every move is audited as ``exposure.transition``.

| From            | To                                          |
|-----------------|---------------------------------------------|
| new             | triaged, false_positive                     |
| triaged         | reset_requested, accepted_risk, false_positive |
| reset_requested | reset_completed, triaged                    |
| reset_completed | closed                                      |
| accepted_risk   | triaged, closed                             |
| false_positive  | triaged (admin only)                        |

* ``reset_requested`` is reached only through ``app.exposure.reset.request_reset`` (it needs a provider call).
* ``accepted_risk`` needs ``exposures:accept_risk`` and an aware ``accepted_until`` within the next 365 days;
  ``expire_accepted_risk`` moves lapsed acceptances back to ``triaged`` as the system.
* ``closed_at`` is set on ``closed`` and ``false_positive`` and cleared when an exposure is reopened.
* Audit details hold ``{from, to, note, email_masked}`` (+ ``accepted_until``); addresses typed into notes are
  masked before they reach the append-only audit log.

Functions flush through the caller's session and never commit.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.errors import ApiError
from app.core import audit, crypto
from app.models import Exposure, utcnow
from app.security.rbac import Principal, Role

TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"triaged", "false_positive"}),
    "triaged": frozenset({"reset_requested", "accepted_risk", "false_positive"}),
    "reset_requested": frozenset({"reset_completed", "triaged"}),
    "reset_completed": frozenset({"closed"}),
    "accepted_risk": frozenset({"triaged", "closed"}),
    "false_positive": frozenset({"triaged"}),
    "closed": frozenset(),
}
CLOSED_STATUSES = frozenset({"closed", "false_positive"})
OPEN_STATUSES = ("new", "triaged", "reset_requested")
MAX_ACCEPTANCE = dt.timedelta(days=365)
EXPIRY_NOTE = "risk acceptance expired"
SYSTEM_ACTOR = "scheduler"
_EMAIL_RE = re.compile(r"[^\s@<>()\[\],;:\"']+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


def can_transition(source: str, target: str) -> bool:
    return target in TRANSITIONS.get(source, frozenset())


def mask_emails(text: str | None) -> str | None:
    """Mask every email-looking token (``jane@x.example`` -> ``j***@x.example``)."""
    if text is None:
        return None
    return _EMAIL_RE.sub(lambda m: crypto.mask_email(m.group(0)), text)


def _invalid(field: str, message: str) -> ApiError:
    details = [{"loc": ["body", field], "msg": message, "type": "value_error"}]
    return ApiError(422, "validation_error", "Request validation failed", details=details)


def _check_acceptance(actor: Principal | None, until: dt.datetime | None, now: dt.datetime) -> dt.datetime:
    if actor is not None and not actor.has("exposures:accept_risk"):
        raise ApiError(403, "forbidden", "Accepting a risk requires the exposures:accept_risk permission")
    if until is None:
        raise _invalid("accepted_until", "accepted_until is required for accepted_risk")
    if until.tzinfo is None:
        raise _invalid("accepted_until", "accepted_until must include a timezone")
    if not now < until <= now + MAX_ACCEPTANCE:
        raise _invalid("accepted_until", "accepted_until must be in the future and at most 365 days away")
    return until


async def record_transition(
    session: AsyncSession,
    exposure: Exposure,
    *,
    source: str,
    target: str,
    actor: Principal | None,
    note: str | None,
    outcome: str = "success",
    action: str = "exposure.transition",
    extra: dict[str, Any] | None = None,
) -> None:
    details: dict[str, Any] = {"from": source, "to": target, "note": mask_emails(note)}
    details["email_masked"] = exposure.email_masked
    details.update(extra or {})
    system = {"actor_type": "system", "actor_display": SYSTEM_ACTOR} if actor is None else {}
    await audit.record(
        session,
        action=action,
        outcome=outcome,
        actor=actor,
        target_type="exposure",
        target_id=str(exposure.id),
        details=details,
        **system,
    )


async def apply(
    session: AsyncSession,
    exposure: Exposure,
    *,
    to: str,
    actor: Principal | None,
    note: str | None = None,
    accepted_until: dt.datetime | None = None,
    now: dt.datetime | None = None,
    action: str = "exposure.transition",
    extra: dict[str, Any] | None = None,
) -> Exposure:
    """Validate and apply one move (any target, including ``reset_requested``) and audit it.

    ``actor=None`` is the system (scheduled jobs). The reset workflow calls this after its provider succeeded.
    """
    now = now or utcnow()
    source = exposure.status
    if not can_transition(source, to):
        raise ApiError(409, "invalid_transition", f"An exposure cannot move from {source} to {to}")
    if source == "false_positive" and actor is not None and Role.admin not in actor.roles:
        raise ApiError(403, "forbidden", "Only administrators can reopen a false positive")
    details = dict(extra or {})
    if to == "accepted_risk":
        until = _check_acceptance(actor, accepted_until, now)
        exposure.accepted_until = until
        details["accepted_until"] = until.isoformat()
    if to == "reset_completed":
        exposure.reset_completed_at = now
    exposure.status = to
    exposure.closed_at = now if to in CLOSED_STATUSES else None
    await session.flush()
    await record_transition(
        session, exposure, source=source, target=to, actor=actor, note=note, action=action, extra=details
    )
    return exposure


async def transition(
    session: AsyncSession,
    exposure: Exposure,
    *,
    to: str,
    actor: Principal | None,
    note: str | None = None,
    accepted_until: dt.datetime | None = None,
    now: dt.datetime | None = None,
) -> Exposure:
    """``POST /exposures/{id}/transition``: every move except ``reset_requested`` (use the reset endpoint)."""
    if to == "reset_requested":
        raise ApiError(409, "use_reset", "Request a password reset with POST /exposures/{id}/reset")
    return await apply(session, exposure, to=to, actor=actor, note=note, accepted_until=accepted_until, now=now)


async def expire_accepted_risk(session: AsyncSession, *, now: dt.datetime | None = None) -> int:
    """Lapsed risk acceptances go back to ``triaged`` (audited as the system); returns how many moved."""
    now = now or utcnow()
    stmt = (
        select(Exposure)
        .where(Exposure.status == "accepted_risk", Exposure.accepted_until <= now)
        .order_by(Exposure.accepted_until)
        .with_for_update(skip_locked=True)
    )
    moved = 0
    for exposure in (await session.execute(stmt)).scalars():
        await apply(session, exposure, to="triaged", actor=None, note=EXPIRY_NOTE, now=now)
        moved += 1
    return moved
