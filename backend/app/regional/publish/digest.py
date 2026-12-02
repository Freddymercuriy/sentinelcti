"""Daily digest (task ``sentinel.regional.digest``; beat runs it every minute, it acts once the local time is due).

Immediate posts are for incidents at or above ``thresholds.immediate_min_severity`` (default ``high``). Every other
publishable incident goes into one digest per channel and local date, at ``regional_settings.digest.time`` in
``digest.timezone`` (default 09:00 Asia/Tashkent). The digest of date D covers incidents with activity in the 24
hours before D's digest time: a new report, or an analyst's approval (for incidents last seen within the 72 h
publication window). ``UNIQUE(channel_id, digest_date) WHERE kind = 'digest'`` makes it idempotent per date:
reruns, retries and concurrent workers never send a second digest for the same day. An empty digest is not sent.

The clock is injectable (``now``) for tests. Publishing must be enabled (``regional_settings.publishing``) and the
digest itself enabled (``digest.enabled``); otherwise nothing happens.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import uuid
import zoneinfo
from typing import Any

from sqlalchemy import and_, or_, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_sessionmaker
from app.models import RegionalIncident, utcnow
from app.models.regional import DEFAULT_DIGEST, RegionalPublication
from app.regional.publish import render, sender
from app.regional.registry import get_settings_row

MAX_DIGEST_INCIDENTS = 100


def digest_moment(now: dt.datetime, digest: dict[str, Any]) -> tuple[dt.date, dt.datetime] | None:
    """``(local date, digest time as an aware datetime)`` once today's digest time has passed, else ``None``."""
    if digest.get("enabled") is False:
        return None
    try:
        zone = zoneinfo.ZoneInfo(str(digest.get("timezone") or DEFAULT_DIGEST["timezone"]))
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        zone = zoneinfo.ZoneInfo(str(DEFAULT_DIGEST["timezone"]))
    hh, _, mm = str(digest.get("time") or DEFAULT_DIGEST["time"]).partition(":")
    try:
        at = dt.time(int(hh), int(mm))
    except ValueError:
        at = dt.time(9, 0)
    local = now.astimezone(zone)
    moment = dt.datetime.combine(local.date(), at, tzinfo=zone)
    if local < moment:
        return None
    return local.date(), moment


async def digest_incidents(
    session: AsyncSession, start: dt.datetime, end: dt.datetime, *, since: dt.datetime, floor: int, by_reliability: dict
) -> list[RegionalIncident]:
    rows = list(
        (
            await session.execute(
                select(RegionalIncident)
                .where(
                    or_(
                        and_(RegionalIncident.last_seen_at >= start, RegionalIncident.last_seen_at < end),
                        and_(
                            RegionalIncident.publish_review == "approved",
                            RegionalIncident.publish_reviewed_at >= start,
                            RegionalIncident.publish_reviewed_at < end,
                            RegionalIncident.last_seen_at >= end - sender.WINDOW,
                        ),
                    ),
                    RegionalIncident.review_status != "irrelevant",
                )
                .order_by(RegionalIncident.last_seen_at, RegionalIncident.id)
            )
        ).scalars()
    )
    rows = [
        i
        for i in rows
        if sender.SEVERITY_RANK.get(i.severity, 0) < floor
        and start <= sender.activity_at(i) < end
        and sender.eligible_since(i, since)
    ]
    facts = await sender.incident_facts(session, [i.id for i in rows])
    chosen = [
        i for i in rows if sender.publishable(i, facts[i.id], sender.decision_for(i, facts[i.id], by_reliability))
    ]
    return chosen[:MAX_DIGEST_INCIDENTS]


async def plan_digest(session: AsyncSession, now: dt.datetime) -> dict[str, Any]:
    """Create today's digest rows (one per feed channel) when due; returns what happened."""
    row = await get_settings_row(session)
    since = sender.enabled_since(row)
    if since is None:
        return {"skipped": "publishing_disabled"}
    moment = digest_moment(now, dict(row.digest or {}))
    if moment is None:
        return {"skipped": "not_due"}
    day, end = moment
    channels = await sender.publishing_channels(session)
    if not channels:
        return {"skipped": "no_channel"}
    existing = set(
        (
            await session.execute(
                select(RegionalPublication.channel_id).where(
                    RegionalPublication.kind == "digest", RegionalPublication.digest_date == day
                )
            )
        ).scalars()
    )
    todo = [c for c in channels if c.id not in existing]
    if not todo:
        return {"skipped": "already_planned", "date": day.isoformat()}
    incidents = await digest_incidents(
        session,
        end - dt.timedelta(hours=24),
        end,
        since=since,
        floor=sender.immediate_floor(row),
        by_reliability=dict(row.publication_policy_by_reliability or {}),
    )
    if not incidents:
        return {"skipped": "empty", "date": day.isoformat()}
    created = 0
    for channel in todo:
        result = await session.execute(
            insert(RegionalPublication)
            .values(
                id=uuid.uuid4(),
                channel_id=channel.id,
                kind="digest",
                status="pending",
                digest_date=day,
                snapshot={"incident_ids": [str(i.id) for i in incidents]},
                created_at=now,
                updated_at=now,
            )
            .on_conflict_do_nothing(index_elements=["channel_id", "digest_date"], index_where=text("kind = 'digest'"))
            .returning(RegionalPublication.id)
        )
        created += int(result.scalar() is not None)
    return {"planned": created, "date": day.isoformat(), "incidents": len(incidents)}


async def render_digest_for(
    session: AsyncSession, pub: RegionalPublication, by_reliability: dict[str, str], *, auto_llm_summary: bool
) -> str | None:
    """Digest text from the incidents recorded in the row (still publishable ones only; ``None`` if none left). The
    summaries follow the post rule (``policy.use_stored_summary``): an unreviewed LLM summary only with the opt-in."""
    ids = []
    for raw in (pub.snapshot or {}).get("incident_ids") or []:
        try:
            ids.append(uuid.UUID(str(raw)))
        except ValueError:
            continue
    if not ids or pub.digest_date is None:
        return None
    incidents = list(
        (
            await session.execute(
                select(RegionalIncident)
                .where(RegionalIncident.id.in_(ids))
                .order_by(RegionalIncident.last_seen_at, RegionalIncident.id)
            )
        ).scalars()
    )
    facts = await sender.incident_facts(session, [i.id for i in incidents])
    entries = []
    for incident in incidents:
        decision = sender.decision_for(incident, facts[incident.id], by_reliability)
        if not sender.publishable(incident, facts[incident.id], decision):
            continue
        view = sender.build_view(incident, facts[incident.id], decision, auto_llm_summary=auto_llm_summary)
        entries.append(
            render.DigestEntry(
                severity=incident.severity,
                category=incident.category,
                countries=list(incident.countries or []),
                summary_uz=render.summary_text(view),
                is_claim=incident.is_claim,
                source_url=view.source_url,
                unverified=decision == "auto_labeled",
                confidence=view.confidence,
            )
        )
    if not entries:
        return None
    return render.render_digest(pub.digest_date, entries)


async def run_digest(*, now: dt.datetime | None = None, sleep: sender.Sleep = asyncio.sleep) -> dict[str, Any]:
    """The beat task: plan today's digest when due, then send due rows."""
    now = now or utcnow()
    async with get_sessionmaker()() as session:
        result = await plan_digest(session, now)
        await session.commit()
    if result.get("planned"):
        result["sent"] = await sender.send_due(now=now, sleep=sleep)
    return result


__all__ = ["digest_moment", "plan_digest", "render_digest_for", "run_digest"]
