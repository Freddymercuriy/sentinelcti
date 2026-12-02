"""Quarantine upkeep (task ``sentinel.media.purge``, media worker, every 15 minutes).

The media worker is the only service that mounts the quarantine volume, so the strict file deadline is enforced
here (the core retention purge, ``app.core.privacy.purge_expired``, drops the database side of the same rules and
deletes the files too where the volume is mounted):

1. **Due files**: a row whose ``stored_until`` falls before the next run (``PURGE_EVERY``), or whose file would be
   older than the ``regional_media_files`` policy (7 days at most) by then, loses its file and its ``stored_path``
   now, so no file outlives its deadline while the media worker runs. A queued row whose file goes this way ends
   ``failed`` (``file_expired``). A legal hold does not extend the 7 days: the deadline is strict.
2. **Stale rows**: a row ``processing`` for 30 minutes (a killed worker) ends ``failed`` (``stale``) and loses its
   file; a row still ``queued`` after 15 minutes is queued again (``sentinel.media.process`` only claims ``queued``
   rows, so a repeat is harmless).
3. **Lost intakes**: items that still hold image URLs 15 minutes after they were stored go to intake again while
   media analysis is on; when it is off, or the item was not kept, the URLs are dropped.
4. **Disk sweep**: every file in the quarantine directories that no row refers to is deleted once it is an hour old
   (the hour covers a file being written before its row commits), and every file that would be older than 7 days by
   the next run is deleted whatever refers to it.

Counters only; no path, URL or text is logged.
"""

from __future__ import annotations

import datetime as dt
import logging
from collections import Counter
from collections.abc import Sequence
from typing import Any

from sqlalchemy import func, or_, select, update

from app.db import get_sessionmaker
from app.models import RegionalItem, RegionalMedia, utcnow
from app.regional.media import policy, storage
from app.regional.media.intake import KEPT_STATUSES, enqueue_process, file_ttl
from app.regional.registry import get_settings_row

logger = logging.getLogger(__name__)

PURGE_EVERY = dt.timedelta(minutes=15)  # the media tick (BEAT_SCHEDULE "regional-media-tick"); deadlines lead by it
STALE_PROCESSING = dt.timedelta(minutes=30)
REQUEUE_AGE = dt.timedelta(minutes=15)
ORPHAN_GRACE = dt.timedelta(hours=1)
BATCH = 200


def enqueue_intake(item_ids: Sequence[Any]) -> None:
    """Queue ``sentinel.media.intake`` per item (seam for tests: the test broker is unreachable)."""
    from app.workers.celery_app import celery_app

    for item_id in item_ids:
        celery_app.send_task("sentinel.media.intake", args=[str(item_id)])


async def purge_media(now: dt.datetime | None = None) -> dict[str, int]:
    now = now or utcnow()
    maker = get_sessionmaker()
    stats: Counter[str] = Counter()
    requeue: list[str] = []
    intake: list[Any] = []

    async with maker() as session:
        ttl = await file_ttl(session)
        # 1. due files (strict deadline; legal hold does not apply)
        due = (
            await session.execute(
                select(RegionalMedia)
                .where(
                    RegionalMedia.stored_path.is_not(None),
                    RegionalMedia.status != "processing",
                    or_(
                        RegionalMedia.stored_until <= now + PURGE_EVERY,
                        RegionalMedia.created_at < now + PURGE_EVERY - ttl,
                    ),
                )
                .limit(BATCH)
                .with_for_update(skip_locked=True)
            )
        ).scalars()
        for row in due:
            stats["files_deleted"] += int(storage.delete(row.stored_path))
            row.stored_path = None
            if row.status == "queued":
                row.status, row.note = "failed", "file_expired"
            row.updated_at = now
            stats["files_due"] += 1

        # 2. stale processing rows and queued rows whose task was lost
        stale = (
            await session.execute(
                select(RegionalMedia)
                .where(RegionalMedia.status == "processing", RegionalMedia.updated_at < now - STALE_PROCESSING)
                .limit(BATCH)
                .with_for_update(skip_locked=True)
            )
        ).scalars()
        for row in stale:
            storage.delete(row.stored_path)
            storage.delete(storage.relative(storage.SANITIZED, row.sha256, "png"))
            row.stored_path, row.status, row.note, row.updated_at = None, "failed", "stale", now
            stats["stale_failed"] += 1
        requeue = list(
            (
                await session.scalars(
                    select(RegionalMedia.sha256)
                    .where(RegionalMedia.status == "queued", RegionalMedia.updated_at < now - REQUEUE_AGE)
                    .limit(BATCH)
                )
            ).all()
        )

        # 3. lost intakes
        enabled = policy.media_enabled(await get_settings_row(session))
        waiting = func.cardinality(RegionalItem.media_urls) > 0
        if enabled:
            dropped = await session.execute(
                update(RegionalItem)
                .where(waiting, RegionalItem.status.not_in(KEPT_STATUSES), RegionalItem.status != "new")
                .values(media_urls=[])
            )
            intake = list(
                (
                    await session.scalars(
                        select(RegionalItem.id)
                        .where(
                            waiting,
                            RegionalItem.status.in_(KEPT_STATUSES),
                            RegionalItem.fetched_at < now - REQUEUE_AGE,
                        )
                        .limit(BATCH)
                    )
                ).all()
            )
        else:
            dropped = await session.execute(update(RegionalItem).where(waiting).values(media_urls=[]))
        stats["urls_dropped_items"] += int(getattr(dropped, "rowcount", 0) or 0)
        await session.commit()

    # 4. disk sweep
    stats.update(await sweep_disk(now))
    if requeue:
        enqueue_process(requeue)
        stats["requeued"] += len(requeue)
    if intake:
        enqueue_intake(intake)
        stats["intake_requeued"] += len(intake)
    return dict(stats)


async def sweep_disk(now: dt.datetime) -> dict[str, int]:
    """Delete unreferenced files older than ``ORPHAN_GRACE`` and every file older than ``FILE_TTL`` by the next run."""
    stats: Counter[str] = Counter()
    found = storage.files()
    if not found:
        return {}
    maker = get_sessionmaker()
    async with maker() as session:
        paths = [rel for rel, _ in found]
        referenced: set[str] = set()
        for start in range(0, len(paths), 500):
            chunk = paths[start : start + 500]
            referenced.update(
                p
                for p in await session.scalars(
                    select(RegionalMedia.stored_path).where(RegionalMedia.stored_path.in_(chunk))
                )
                if p
            )
        expired: list[str] = []
        for rel, path in found:
            try:
                modified = dt.datetime.fromtimestamp(path.stat().st_mtime, tz=dt.UTC)
            except OSError:
                continue
            age = now - modified
            if age > policy.FILE_TTL - PURGE_EVERY:
                stats["sweep_expired"] += int(storage.delete(rel))
                if rel in referenced:
                    expired.append(rel)
            elif rel not in referenced and age > ORPHAN_GRACE:
                stats["sweep_orphans"] += int(storage.delete(rel))
        if expired:
            await session.execute(
                update(RegionalMedia)
                .where(RegionalMedia.stored_path.in_(expired))
                .values(stored_path=None, updated_at=now)
            )
            await session.commit()
    return dict(stats)
