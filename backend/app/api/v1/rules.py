"""Alert rules (Module 7): CRUD with optimistic locking, the condition schema and dry runs.

See docs/API.md "Rules". Condition errors are 422 ``validation_error`` with one ``{loc, msg, type, path}``
detail per problem (``loc`` prefixed with the body path, ``path`` the JSON path inside ``conditions``).
Writes record ``rule.create`` / ``rule.update`` (with the field diff) / ``rule.delete`` audit entries.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting import attack, conditions, engine, scoring
from app.alerting.schemas import RuleIn, RuleOut, RuleTestIn, RuleTestOut, RuleUpdate
from app.api.errors import ApiError
from app.core import audit
from app.db import get_session
from app.models import AlertRule, NotificationChannel
from app.security.deps import require
from app.security.rbac import Principal

router = APIRouter(prefix="/rules", tags=["rules"])

RULE_FIELDS = tuple(RuleIn.model_fields)


def _jsonable(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    return value


def _snapshot(values: dict[str, Any]) -> dict[str, Any]:
    return {field: _jsonable(values.get(field)) for field in RULE_FIELDS}


def _rule_values(rule: AlertRule) -> dict[str, Any]:
    return {field: getattr(rule, field) for field in RULE_FIELDS}


async def _validate(session: AsyncSession, body: RuleIn, prefix: tuple[str, ...]) -> None:
    """Collect every semantic problem (conditions, techniques, channels) into one 422."""
    details: list[dict[str, Any]] = [
        error.as_detail((*prefix, "conditions"))
        for error in conditions.validate_conditions(body.event_type, body.conditions)
    ]
    unknown = set(await attack.unknown_techniques(session, body.attack_techniques))
    details += [
        {"loc": [*prefix, "attack_techniques", str(i)], "msg": "unknown ATT&CK technique", "type": "unknown_technique"}
        for i, technique in enumerate(body.attack_techniques)
        if technique in unknown
    ]
    if body.channel_ids:
        found = set(
            (
                await session.execute(
                    select(NotificationChannel.id).where(NotificationChannel.id.in_(body.channel_ids))
                )
            ).scalars()
        )
        details += [
            {"loc": [*prefix, "channel_ids", str(i)], "msg": "unknown notification channel", "type": "unknown_channel"}
            for i, channel_id in enumerate(body.channel_ids)
            if channel_id not in found
        ]
    if details:
        raise ApiError(422, "validation_error", "Rule validation failed", details=details)


async def _ensure_unique_name(session: AsyncSession, name: str, exclude: uuid.UUID | None = None) -> None:
    stmt = select(AlertRule.id).where(AlertRule.name == name)
    if exclude is not None:
        stmt = stmt.where(AlertRule.id != exclude)
    if await session.scalar(stmt) is not None:
        raise ApiError(409, "conflict", "A rule with this name already exists")


async def _get(session: AsyncSession, rule_id: uuid.UUID, *, lock: bool = False) -> AlertRule:
    rule = await session.get(AlertRule, rule_id, with_for_update=lock, populate_existing=lock)
    if rule is None:
        raise ApiError(404, "not_found", "Rule not found")
    return rule


def _out(rule: AlertRule) -> RuleOut:
    return RuleOut.model_validate(rule)


@router.get("", response_model=list[RuleOut])
async def list_rules(
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("rules:read")),
) -> list[RuleOut]:
    rules = (await session.execute(select(AlertRule).order_by(AlertRule.name))).scalars()
    return [_out(rule) for rule in rules]


@router.post("", status_code=201, response_model=RuleOut)
async def create_rule(
    body: RuleIn,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("rules:write")),
) -> RuleOut:
    await _validate(session, body, ("body",))
    await _ensure_unique_name(session, body.name)
    values = body.model_dump()
    values["attack_techniques"] = list(dict.fromkeys(body.attack_techniques))
    rule = AlertRule(**values, created_by=principal.user_id, updated_by=principal.user_id)
    session.add(rule)
    await session.flush()
    await audit.record(
        session,
        action="rule.create",
        actor=principal,
        target_type="rule",
        target_id=str(rule.id),
        details=_snapshot(values),
    )
    await session.commit()
    await session.refresh(rule)
    return _out(rule)


@router.get("/schema")
async def rule_schema(_: Principal = Depends(require("rules:read"))) -> dict[str, Any]:
    return conditions.schema()


@router.post("/test", response_model=RuleTestOut)
async def test_rule(
    body: RuleTestIn,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("rules:write")),
) -> RuleTestOut:
    """Dry run: evaluate and score one event against an unsaved rule. Reads only, never writes."""
    await _validate(session, body.rule, ("body", "rule"))
    event = body.event
    asset = None
    if event.event_type in conditions.ASSET_EVENT_TYPES:
        asset = await engine.load_asset(session, event.asset_id or event.payload.get("asset_id"))
    if event.asset_id is not None and asset is None:
        raise ApiError(
            422,
            "validation_error",
            "Rule test failed validation",
            details=[{"loc": ["body", "event", "asset_id"], "msg": "unknown asset", "type": "unknown_asset"}],
        )
    risk = scoring.score_event(event.event_type, event.payload, criticality=asset.criticality if asset else None)
    severity, _breakdown = scoring.apply_rule_severity(
        risk, floor=body.rule.severity_floor, override=body.rule.severity_override
    )
    if body.rule.event_type != event.event_type:
        return RuleTestOut(
            matched=False,
            risk_score=risk.score,
            severity=severity,
            reasons=[f"the rule applies to {body.rule.event_type} events, not {event.event_type}"],
        )
    context = conditions.build_context(
        event.event_type,
        event.payload,
        asset=asset.snapshot() if asset else None,
        risk_score=risk.score,
        severity=risk.severity,
    )
    return RuleTestOut(
        matched=conditions.evaluate(body.rule.conditions, context),
        risk_score=risk.score,
        severity=severity,
        reasons=conditions.explain(body.rule.conditions, context),
    )


@router.get("/{rule_id}", response_model=RuleOut)
async def get_rule(
    rule_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    _: Principal = Depends(require("rules:read")),
) -> RuleOut:
    return _out(await _get(session, rule_id))


@router.put("/{rule_id}", response_model=RuleOut)
async def update_rule(
    rule_id: uuid.UUID,
    body: RuleUpdate,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("rules:write")),
) -> RuleOut:
    rule = await _get(session, rule_id, lock=True)
    if body.version != rule.version:
        raise ApiError(
            409,
            "conflict",
            "The rule was changed by someone else; reload it and retry",
            details={"current_version": rule.version},
        )
    await _validate(session, body, ("body",))
    await _ensure_unique_name(session, body.name, exclude=rule.id)
    before = _snapshot(_rule_values(rule))
    values = body.model_dump(include=set(RULE_FIELDS))
    values["attack_techniques"] = list(dict.fromkeys(body.attack_techniques))
    after = _snapshot(values)
    changes = {
        field: {"from": before[field], "to": after[field]} for field in RULE_FIELDS if before[field] != after[field]
    }
    for field, value in values.items():
        setattr(rule, field, value)
    rule.version += 1
    rule.updated_by = principal.user_id
    await audit.record(
        session,
        action="rule.update",
        actor=principal,
        target_type="rule",
        target_id=str(rule.id),
        details={"version": rule.version, "changes": changes},
    )
    await session.commit()
    await session.refresh(rule)
    return _out(rule)


@router.delete("/{rule_id}", status_code=204, response_class=Response)
async def delete_rule(
    rule_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    principal: Principal = Depends(require("rules:write")),
) -> Response:
    rule = await _get(session, rule_id, lock=True)
    await audit.record(
        session,
        action="rule.delete",
        actor=principal,
        target_type="rule",
        target_id=str(rule.id),
        details={"name": rule.name, "event_type": rule.event_type, "version": rule.version},
    )
    await session.delete(rule)
    await session.commit()
    return Response(status_code=204)
