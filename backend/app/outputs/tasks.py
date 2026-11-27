"""Celery tasks of the outputs module (thin wrappers; test ``app.outputs.delivery`` directly).

* ``sentinel.notify.sweep`` (beat, every 30 s): the primary delivery path (pending + due retries, SKIP LOCKED).
* ``sentinel.notify.deliver(notification_id)``: one attempt for one notification (e.g. a manual retry).
"""

from __future__ import annotations

import uuid
from typing import Any

from app.outputs import delivery
from app.workers.runtime import run_async

# Defined before the Celery app is imported (see app/intel/tasks.py): celery_app collects BEAT_SCHEDULE on import.
BEAT_SCHEDULE: dict[str, dict[str, Any]] = {
    # expires: a sweep that waited longer than its interval is superseded by the next one
    "notify-sweep": {"task": "sentinel.notify.sweep", "schedule": 30.0, "options": {"expires": 25}},
}

from app.workers.celery_app import celery_app  # noqa: E402


@celery_app.task(name="sentinel.notify.deliver", ignore_result=True)
def deliver_notification(notification_id: str) -> str | None:
    return run_async(delivery.deliver(notification_id))


@celery_app.task(name="sentinel.notify.sweep", ignore_result=True)
def sweep_notifications() -> dict[str, int]:
    return run_async(delivery.sweep())


def enqueue_deliver(notification_id: uuid.UUID | str) -> None:
    """Seam for callers that want an immediate attempt (tests monkeypatch it; the test broker is unreachable)."""
    deliver_notification.delay(str(notification_id))
