"""Publication planner and sender (task ``sentinel.regional.publish_due``, every minute).

One run:

1. ``evaluate``: recompute the policy decision (``policy.decide``) of every incident seen in the last
   ``WINDOW`` and store it in ``regional_incidents.publish_decision`` (the review queue reads it). This runs even
   while publishing is off, so the queue keeps working. An approved ``review`` incident that changed significantly
   since its last publication goes back into the queue (``publish_review`` cleared): the update needs a new review.
2. ``plan`` (only when ``regional_settings.publishing.enabled``): for every enabled ``telegram`` channel with
   ``regional_feed = true``, a ``post`` row for each publishable incident at or above
   ``thresholds.immediate_min_severity`` (``UNIQUE(incident_id, channel_id) WHERE kind = 'post'`` keeps it to one
   post, whatever the retries and concurrent runs), and an ``update`` row (a reply to the post) when a posted
   incident changed significantly (``significant_change``). Everything below the threshold goes to the daily digest
   (``app.regional.publish.digest``). Only incidents seen since publishing was last enabled are planned, so turning
   it on never floods the channel with the backlog.
3. ``send_due``: each due row is locked (``FOR UPDATE SKIP LOCKED``), re-checked (publishing on, channel enabled,
   incident still publishable: the decision is recomputed right before sending) and sent. At most one message per
   second per chat (Redis). HTTP 429 honours ``parameters.retry_after``; other failures reuse the alert delivery
   backoff (``app.outputs.delivery``: 30 s ... 2 h, dead after ``MAX_ATTEMPTS``).

A sent ``post`` or ``update`` publishes the incident's ``relevant`` items (``mark_items_published``: status
``published`` and one ``regional.item_published`` event each, ids only). Nothing here writes to ``alerts`` or
``notifications``. ``last_error`` is sanitized with the bot token as a secret.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import uuid
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import and_, any_, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import emit
from app.core.redis import get_redis
from app.db import get_sessionmaker
from app.models import (
    FeedSource,
    NotificationChannel,
    RegionalIncident,
    RegionalItem,
    RegionalMedia,
    RegionalSourceProfile,
    utcnow,
)
from app.models.regional import RegionalPublication
from app.outputs.channels.telegram import TelegramApiError, TelegramChannel
from app.outputs.delivery import MAX_ATTEMPTS, backoff_delay, channel_secret
from app.outputs.sanitize import sanitize_error
from app.regional.publish import policy, render
from app.regional.registry import get_settings_row

logger = logging.getLogger(__name__)

WINDOW = dt.timedelta(hours=72)
STALE_AFTER = dt.timedelta(hours=24)
CHAT_INTERVAL_MS = 1000
MAX_THROTTLE_WAIT = 5.0
SEND_BATCH = 30
PLAN_LOCK_KEY = 0x5E7_0003  # transaction-scoped advisory lock: one planner at a time
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
PUBLISHABLE = ("auto", "auto_labeled")
FINAL = ("sent", "failed", "dead")
Sleep = Callable[[float], Awaitable[None]]


# --------------------------------------------------------------------------- settings


def publishing_settings(row: Any) -> dict[str, Any]:
    return dict(getattr(row, "publishing", None) or {})


def enabled_since(row: Any) -> dt.datetime | None:
    """When publishing was last switched on (``None``: off)."""
    publishing = publishing_settings(row)
    if publishing.get("enabled") is not True:
        return None
    raw = publishing.get("enabled_at")
    try:
        when = dt.datetime.fromisoformat(raw) if isinstance(raw, str) else None
    except ValueError:
        when = None
    return _utc(when) if when else dt.datetime(1970, 1, 1, tzinfo=dt.UTC)


def approved(incident: RegionalIncident) -> bool:
    return incident.publish_review == "approved"


def eligible_since(incident: RegionalIncident, since: dt.datetime) -> bool:
    """Switching publishing on never floods the channel with the backlog: an incident counts only when it was seen
    after ``enabled_at``, or when an analyst approved its publication (explicit consent, still bounded by the
    72 h window)."""
    return approved(incident) or _utc(incident.last_seen_at) >= since


def activity_at(incident: RegionalIncident) -> dt.datetime:
    """Latest activity: the last report, or the analyst's approval when that is later (it places an approved
    lower-severity incident in the next digest)."""
    last = _utc(incident.last_seen_at)
    if approved(incident) and incident.publish_reviewed_at is not None:
        return max(last, _utc(incident.publish_reviewed_at))
    return last


def auto_llm_summary(row: Any) -> bool:
    """Admin opt-in ``publishing.auto_llm_summary`` (missing = off): LLM summaries in posts no analyst approved."""
    return publishing_settings(row).get("auto_llm_summary") is True


def immediate_floor(row: Any) -> int:
    value = (row.thresholds or {}).get("immediate_min_severity") or "high"
    return SEVERITY_RANK.get(str(value), SEVERITY_RANK["high"])


async def publishing_channels(session: AsyncSession) -> list[NotificationChannel]:
    rows = (
        await session.execute(
            select(NotificationChannel)
            .where(NotificationChannel.type == "telegram", NotificationChannel.enabled.is_(True))
            .order_by(NotificationChannel.created_at, NotificationChannel.id)
        )
    ).scalars()
    return [c for c in rows if (c.config or {}).get("regional_feed") is True]


# --------------------------------------------------------------------------- incident facts


@dataclass
class IncidentFacts:
    sources: dict[str, policy.SourceFacts] = field(default_factory=dict)
    relevant_items: int = 0
    urls: list[tuple[str, str, dt.datetime]] = field(default_factory=list)  # (reliability, url, fetched_at)
    personal_media: bool = False  # an attached image showed personal data (stage 5): capped at review


async def incident_facts(session: AsyncSession, incident_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, IncidentFacts]:
    out: dict[uuid.UUID, IncidentFacts] = defaultdict(IncidentFacts)
    if not incident_ids:
        return out
    rows = await session.execute(
        select(
            RegionalItem.incident_id,
            RegionalItem.status,
            RegionalItem.canonical_url,
            RegionalItem.fetched_at,
            FeedSource.key,
            FeedSource.connector,
            FeedSource.reliability,
            RegionalSourceProfile.publication_policy,
        )
        .join(FeedSource, FeedSource.id == RegionalItem.source_id)
        .outerjoin(RegionalSourceProfile, RegionalSourceProfile.source_id == FeedSource.id)
        .where(RegionalItem.incident_id.in_(list(incident_ids)))
    )
    for incident_id, status, url, fetched_at, key, connector, reliability, pub_policy in rows.all():
        if incident_id is None:  # pragma: no cover - filtered by the IN clause
            continue
        facts = out[incident_id]
        facts.sources[key] = policy.SourceFacts(
            key=key, connector=connector, reliability=reliability, publication_policy=pub_policy
        )
        if status in ("relevant", "published"):
            facts.relevant_items += 1
        if url and connector not in policy.NEVER_CONNECTORS:
            facts.urls.append((reliability or "F", url, fetched_at))
    personal = await session.scalars(
        select(RegionalItem.incident_id)
        .join(
            RegionalMedia,
            or_(RegionalMedia.item_id == RegionalItem.id, RegionalMedia.sha256 == any_(RegionalItem.media_sha256)),
        )
        .where(RegionalItem.incident_id.in_(list(incident_ids)), RegionalMedia.contains_personal_data.is_(True))
        .distinct()
    )
    for incident_id in personal:
        if incident_id is not None:
            out[incident_id].personal_media = True
    return out


def decision_for(incident: RegionalIncident, facts: IncidentFacts, by_reliability: dict[str, str]) -> str:
    return policy.decide(
        facts.sources.values(),
        is_claim=incident.is_claim,
        independent_sources=incident.independent_source_count,
        by_reliability=by_reliability,
        personal_media=facts.personal_media,
    )


def confirmed(incident: RegionalIncident, facts: IncidentFacts) -> bool:
    """Only incidents an analyst or the pipeline confirmed as relevant (borderline-only incidents wait); an analyst
    approving the publication confirms it too."""
    if incident.review_status == "irrelevant":
        return False
    return (
        incident.review_status == "relevant"
        or incident.publish_review == "approved"
        or incident.global_critical
        or facts.relevant_items > 0
    )


def publishable(incident: RegionalIncident, facts: IncidentFacts, decision: str) -> bool:
    if not confirmed(incident, facts) or incident.publish_review == "rejected":
        return False
    return decision in PUBLISHABLE or (decision == "review" and incident.publish_review == "approved")


def snapshot(incident: RegionalIncident) -> dict[str, Any]:
    return {
        "severity": incident.severity,
        "is_claim": incident.is_claim,
        "source_count": incident.source_count,
        "independent_source_count": incident.independent_source_count,
        "cves": sorted(incident.cves or []),
    }


def significant_change(before: dict[str, Any], incident: RegionalIncident) -> bool:
    """Worth a reply to the original post: the severity went up, or an attacker claim was confirmed."""
    if not before:
        return False
    old = SEVERITY_RANK.get(str(before.get("severity")), 0)
    if SEVERITY_RANK.get(incident.severity, 0) > old:
        return True
    return bool(before.get("is_claim")) and not incident.is_claim


def source_url(facts: IncidentFacts) -> str | None:
    """The best-graded stored source URL that may be linked (never onion or download URLs)."""
    for _grade, url, _fetched in sorted(facts.urls, key=lambda u: (u[0], u[2])):
        safe = render.safe_source_url(url)
        if safe:
            return safe
    return None


def build_view(
    incident: RegionalIncident,
    facts: IncidentFacts,
    decision: str,
    *,
    auto_llm_summary: bool,
    update_post: bool = False,
    as_approved: bool = False,
) -> render.PostView:
    """The post's content. ``auto_llm_summary`` is the admin opt-in from the settings (every caller passes it);
    ``as_approved`` renders what an analyst's approval would publish (the review-queue preview)."""
    grades = [s.reliability for s in facts.sources.values()]
    if incident.global_critical:
        grades.append("A")  # CISA KEV
    named = policy.victim_may_be_named(
        victim_disclosure=incident.victim_disclosure,
        grades=grades,
        independent_families=incident.independent_source_count,
    )
    victim = incident.claimed_victim if named and incident.claimed_victim else None
    use_summary = policy.use_stored_summary(
        incident.summary_source, approved=as_approved or approved(incident), auto_llm_summary=auto_llm_summary
    )
    summary = incident.summary_uz if use_summary else None  # None: the template summary
    if not victim and incident.claimed_victim and summary and incident.claimed_victim.casefold() in summary.casefold():
        summary = None  # the summary names a victim that may not be named: fall back to the template
    return render.PostView(
        severity=incident.severity,
        category=incident.category,
        countries=list(incident.countries or []),
        sectors=list(incident.sectors or []),
        is_claim=incident.is_claim,
        confidence=float(incident.confidence or 0),
        source_count=incident.source_count,
        independent_source_count=incident.independent_source_count,
        summary_uz=summary,
        decision=decision,
        global_critical=incident.global_critical,
        cves=list(incident.cves or []),
        victim=victim,
        source_url=source_url(facts),
        update=update_post,
    )


# --------------------------------------------------------------------------- 1. evaluate


async def _window_incidents(session: AsyncSession, now: dt.datetime) -> list[RegionalIncident]:
    return list(
        (
            await session.execute(
                select(RegionalIncident).where(
                    RegionalIncident.last_seen_at >= now - WINDOW, RegionalIncident.review_status != "irrelevant"
                )
            )
        ).scalars()
    )


async def _published_rows(
    session: AsyncSession, incident_ids: Sequence[uuid.UUID]
) -> dict[tuple[uuid.UUID, uuid.UUID], list[RegionalPublication]]:
    """Post/update rows per (incident, channel) that were sent or are still on their way."""
    out: dict[tuple[uuid.UUID, uuid.UUID], list[RegionalPublication]] = defaultdict(list)
    if not incident_ids:
        return out
    rows = (
        await session.execute(
            select(RegionalPublication).where(
                RegionalPublication.incident_id.in_(list(incident_ids)),
                RegionalPublication.kind.in_(("post", "update")),
                RegionalPublication.status.in_(("pending", "retrying", "sent")),
            )
        )
    ).scalars()
    for row in rows:
        if row.incident_id is not None and row.channel_id is not None:
            out[(row.incident_id, row.channel_id)].append(row)
    return out


def last_sent(rows: Sequence[RegionalPublication]) -> RegionalPublication | None:
    sent = [r for r in rows if r.status == "sent" and r.sent_at is not None]
    return max(sent, key=lambda r: (_utc(r.sent_at or r.created_at), r.kind == "update")) if sent else None


async def evaluate(session: AsyncSession, now: dt.datetime) -> dict[str, int]:
    """Store the current decision of every incident in the window; re-open approved incidents that changed."""
    row = await get_settings_row(session)
    by_reliability = dict(row.publication_policy_by_reliability or {})
    incidents = await _window_incidents(session, now)
    facts = await incident_facts(session, [i.id for i in incidents])
    published = await _published_rows(session, [i.id for i in incidents])
    by_incident: dict[uuid.UUID, list[RegionalPublication | None]] = defaultdict(list)
    for (incident_id, _channel), rows in published.items():
        by_incident[incident_id].append(last_sent(rows))
    counts: Counter[str] = Counter()
    for incident in incidents:
        decision = decision_for(incident, facts[incident.id], by_reliability)
        counts[decision] += 1
        values: dict[str, Any] = {}
        if incident.publish_decision != decision:
            values["publish_decision"] = decision
        if (
            decision == "review"
            and incident.publish_review == "approved"
            and any(p is not None and significant_change(p.snapshot or {}, incident) for p in by_incident[incident.id])
        ):
            values["publish_review"] = None  # an update of a reviewed incident needs a new review
            counts["reopened"] += 1
        if values:
            # keep updated_at: it tracks the incident's content, not its publication state
            await session.execute(
                update(RegionalIncident)
                .where(RegionalIncident.id == incident.id)
                .values(**values, updated_at=RegionalIncident.updated_at)
                .execution_options(synchronize_session="fetch")
            )
    return dict(counts)


# --------------------------------------------------------------------------- 2. plan


async def plan(session: AsyncSession, now: dt.datetime) -> dict[str, int]:
    """Queue posts and updates (only while publishing is enabled). Idempotent; serialized by an advisory lock."""
    row = await get_settings_row(session)
    since = enabled_since(row)
    if since is None:
        return {"skipped_disabled": 1}
    if not await session.scalar(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": PLAN_LOCK_KEY}):
        return {"skipped_locked": 1}
    channels = await publishing_channels(session)
    if not channels:
        return {"no_channel": 1}
    by_reliability = dict(row.publication_policy_by_reliability or {})
    floor = immediate_floor(row)
    incidents = [
        i
        for i in await _window_incidents(session, now)
        if eligible_since(i, since) and SEVERITY_RANK.get(i.severity, 0) >= floor
    ]
    facts = await incident_facts(session, [i.id for i in incidents])
    published = await _published_rows(session, [i.id for i in incidents])
    counts: Counter[str] = Counter()
    for incident in incidents:
        decision = decision_for(incident, facts[incident.id], by_reliability)
        if not publishable(incident, facts[incident.id], decision):
            continue
        for channel in channels:
            rows = published.get((incident.id, channel.id), [])
            post = next((r for r in rows if r.kind == "post"), None)
            if post is None:
                inserted = await session.execute(
                    insert(RegionalPublication)
                    .values(
                        id=uuid.uuid4(),
                        incident_id=incident.id,
                        channel_id=channel.id,
                        kind="post",
                        status="pending",
                        decision=decision,
                        snapshot=snapshot(incident),
                        created_at=now,
                        updated_at=now,
                    )
                    .on_conflict_do_nothing(
                        index_elements=["incident_id", "channel_id"], index_where=text("kind = 'post'")
                    )
                    .returning(RegionalPublication.id)
                )
                if inserted.scalar() is not None:
                    counts["post_planned"] += 1
                continue
            if any(r.status != "sent" for r in rows):
                continue  # something for this incident is still on its way
            last = last_sent(rows)
            post_message_id = post.telegram_message_id
            if last is None or post_message_id is None or not significant_change(last.snapshot or {}, incident):
                continue
            session.add(
                RegionalPublication(
                    incident_id=incident.id,
                    channel_id=channel.id,
                    kind="update",
                    status="pending",
                    decision=decision,
                    reply_to_message_id=post_message_id,
                    snapshot=snapshot(incident),
                    created_at=now,
                    updated_at=now,
                )
            )
            counts["update_planned"] += 1
    await session.flush()
    return dict(counts)


# --------------------------------------------------------------------------- 3. send


async def throttle_chat(chat_id: str, *, sleep: Sleep = asyncio.sleep) -> bool:
    """Take the per-chat send slot (1 message per second across workers). False: not available in time."""
    redis = get_redis()
    key = f"sentinel:regional:tg_chat:{chat_id}"
    waited = 0.0
    while True:
        if await redis.set(key, "1", nx=True, px=CHAT_INTERVAL_MS):
            return True
        ttl_ms = await redis.pttl(key)
        wait = max(ttl_ms, 50) / 1000 if isinstance(ttl_ms, int) and ttl_ms > 0 else 0.05
        if waited + wait > MAX_THROTTLE_WAIT:
            return False
        await sleep(wait)
        waited += wait


async def hold_chat(chat_id: str, seconds: int) -> None:
    """After a 429: keep every sender away from the chat for ``retry_after`` seconds."""
    await get_redis().set(f"sentinel:regional:tg_chat:{chat_id}", "1", px=max(1, seconds) * 1000)


def _utc(value: dt.datetime) -> dt.datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=dt.UTC)


def due_clause(now: dt.datetime) -> Any:
    return and_(
        RegionalPublication.status.in_(("pending", "retrying")),
        or_(RegionalPublication.next_attempt_at.is_(None), RegionalPublication.next_attempt_at <= now),
    )


async def _render(session: AsyncSession, pub: RegionalPublication, settings_row: Any) -> str | None:
    """The text to send, or ``None`` when the incident is no longer publishable."""
    by_reliability = dict(settings_row.publication_policy_by_reliability or {})
    if pub.kind == "digest":
        from app.regional.publish.digest import render_digest_for

        return await render_digest_for(session, pub, by_reliability, auto_llm_summary=auto_llm_summary(settings_row))
    if pub.incident_id is None:
        return None
    incident = await session.get(RegionalIncident, pub.incident_id)
    if incident is None:
        return None
    facts = (await incident_facts(session, [incident.id]))[incident.id]
    decision = decision_for(incident, facts, by_reliability)
    if not publishable(incident, facts, decision):
        return None
    pub.decision = decision
    pub.snapshot = snapshot(incident)
    view = build_view(
        incident, facts, decision, auto_llm_summary=auto_llm_summary(settings_row), update_post=pub.kind == "update"
    )
    return render.render_post(view)


async def deliver(
    publication_id: uuid.UUID, *, now: dt.datetime | None = None, sleep: Sleep = asyncio.sleep
) -> str | None:
    """One send attempt for one publication row; returns its status (``None``: skipped)."""
    async with get_sessionmaker()() as session:
        pub = await session.scalar(
            select(RegionalPublication)
            .where(RegionalPublication.id == publication_id)
            .with_for_update(skip_locked=True)
        )
        if pub is None or pub.status in FINAL:
            return None
        now = now or utcnow()
        if pub.next_attempt_at is not None and _utc(pub.next_attempt_at) > now:
            return None
        settings_row = await get_settings_row(session)
        if enabled_since(settings_row) is None:
            return None  # publishing off: rows wait (and go stale) but nothing is sent
        if pub.attempts == 0 and _utc(pub.created_at) < now - STALE_AFTER:
            pub.status, pub.last_error = "failed", "stale: not sent within 24 h of being planned"
            await session.commit()
            return pub.status
        channel = await session.get(NotificationChannel, pub.channel_id) if pub.channel_id else None
        if (
            channel is None
            or channel.type != "telegram"
            or not channel.enabled
            or (channel.config or {}).get("regional_feed") is not True
        ):
            pub.status, pub.last_error, pub.next_attempt_at = (
                "failed",
                "channel is disabled or not a feed channel",
                None,
            )
            await session.commit()
            return pub.status
        body = await _render(session, pub, settings_row)
        if body is None:
            pub.status, pub.last_error, pub.next_attempt_at = "failed", "no longer publishable", None
            await session.commit()
            return pub.status
        chat_id = str((channel.config or {}).get("chat_id") or "")
        if not await throttle_chat(chat_id, sleep=sleep):
            pub.next_attempt_at = now + dt.timedelta(seconds=1)  # not an attempt: the chat slot was busy
            await session.commit()
            return pub.status
        token: str | None = None
        pub.attempts += 1
        try:
            token = await channel_secret(channel)
            sender = TelegramChannel(channel.config, token)
            message_id = await sender.send_text(body, reply_to=pub.reply_to_message_id)
        except TelegramApiError as exc:
            error = sanitize_error(exc, secrets=[token])
            if exc.error_code == 429 and exc.retry_after is not None:
                await hold_chat(chat_id, exc.retry_after)
                _failed(pub, error, now, delay=float(exc.retry_after))
            else:
                _failed(pub, error, now)
        except Exception as exc:
            _failed(pub, sanitize_error(exc, secrets=[token]), now)
        else:
            pub.status, pub.sent_at, pub.telegram_message_id = "sent", now, message_id
            pub.last_error = pub.next_attempt_at = None
        log = logger.info if pub.status == "sent" else logger.warning
        log(
            "regional publication",
            extra={
                "publication_id": str(pub.id),
                "kind": pub.kind,
                "status": pub.status,
                "attempts": pub.attempts,
                "error": pub.last_error,
            },
        )
        status = pub.status
        if status == "sent":
            await mark_items_published(session, pub)
        await session.commit()
        return status


async def mark_items_published(session: AsyncSession, pub: RegionalPublication) -> int:
    """RG-03c: a sent ``post`` or ``update`` publishes the incident's ``relevant`` items (status ``published``, one
    ``regional.item_published`` event each with ids only). Items waiting for review keep their status, and a digest
    marks nothing (it may cut lines, so which incidents it carried is not recorded). The policy counts ``relevant``
    and ``published`` items alike, so no publication decision changes. Runs in a savepoint: the message is already
    out, so a failure here is logged and never undoes the ``sent`` status (rolling it back would send it again)."""
    if pub.kind not in ("post", "update") or pub.incident_id is None:
        return 0
    publication_id, incident_id = pub.id, pub.incident_id
    try:
        async with session.begin_nested():
            item_ids = list(
                (
                    await session.execute(
                        update(RegionalItem)
                        .where(RegionalItem.incident_id == incident_id, RegionalItem.status == "relevant")
                        .values(status="published")
                        .returning(RegionalItem.id)
                        .execution_options(synchronize_session=False)
                    )
                ).scalars()
            )
            for item_id in item_ids:
                await emit(
                    session,
                    "regional.item_published",
                    entity_type="regional_item",
                    entity_id=item_id,
                    payload={
                        "item_id": str(item_id),
                        "incident_id": str(incident_id),
                        "publication_id": str(publication_id),
                    },
                )
    except Exception as exc:
        logger.warning(
            "regional items not marked published",
            extra={"publication_id": str(publication_id), "error_type": type(exc).__name__},
        )
        return 0
    return len(item_ids)


def _failed(pub: RegionalPublication, error: str, now: dt.datetime, *, delay: float | None = None) -> None:
    pub.last_error = error[:500]
    if pub.attempts >= MAX_ATTEMPTS:
        pub.status, pub.next_attempt_at = "dead", None
        return
    pub.status = "retrying"
    pub.next_attempt_at = now + dt.timedelta(seconds=delay if delay is not None else backoff_delay(pub.attempts))


async def due_ids(session: AsyncSession, now: dt.datetime, limit: int = SEND_BATCH) -> list[uuid.UUID]:
    return list(
        (
            await session.execute(
                select(RegionalPublication.id)
                .where(due_clause(now))
                .order_by(RegionalPublication.created_at, RegionalPublication.id)
                .limit(limit)
            )
        ).scalars()
    )


async def send_due(*, now: dt.datetime | None = None, sleep: Sleep = asyncio.sleep) -> dict[str, int]:
    now = now or utcnow()
    async with get_sessionmaker()() as session:
        ids = await due_ids(session, now)
    counts: Counter[str] = Counter()
    for publication_id in ids:
        status = await deliver(publication_id, now=now, sleep=sleep)
        if status is not None:
            counts[status] += 1
    return dict(counts)


async def publish_due(*, now: dt.datetime | None = None, sleep: Sleep = asyncio.sleep) -> dict[str, Any]:
    """The beat task: evaluate, plan (when enabled) and send."""
    now = now or utcnow()
    async with get_sessionmaker()() as session:
        evaluated = await evaluate(session, now)
        planned = await plan(session, now)
        await session.commit()
    sent = await send_due(now=now, sleep=sleep)
    return {"evaluated": evaluated, "planned": planned, "sent": sent}
