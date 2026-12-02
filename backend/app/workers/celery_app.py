"""Celery application.

Worker:  celery -A app.workers.celery_app worker -Q default,feeds,alerts,notify,reports,maintenance,regional
Media:   celery -A app.workers.celery_app worker -Q media   (the media worker image only: Tesseract, quarantine volume)
Darkweb: celery -A app.workers.celery_app worker -Q darkweb (the darkweb worker only: Tor proxy, no other egress)
Beat:    celery -A app.workers.celery_app beat   (exactly one replica)

Tasks live in ``app/<pkg>/tasks.py`` (auto-imported). Each module may export ``BEAT_SCHEDULE`` (a dict
merged into the beat schedule). Task names follow ``sentinel.<area>.<action>``; the area selects the queue.
Tasks are thin sync wrappers around async functions run via ``app.workers.runtime.run_async``; unit-test the
async functions directly.
"""

from __future__ import annotations

from typing import Any

from celery import Celery

from app.config import get_settings
from app.core.discovery import import_app_modules

# "media" is consumed only by the media worker (compose profile "media"): image analysis, Module 8 stage 5.
# "darkweb" is consumed only by the darkweb worker (compose profile "darkweb"): onion listings over Tor, stage 6.
QUEUES = ("default", "feeds", "alerts", "notify", "reports", "maintenance", "regional", "media", "darkweb")
TASK_ROUTES = {
    "sentinel.feeds.*": {"queue": "feeds"},
    "sentinel.exposure.*": {"queue": "feeds"},
    "sentinel.events.*": {"queue": "alerts"},
    "sentinel.alerts.*": {"queue": "alerts"},
    "sentinel.notify.*": {"queue": "notify"},
    "sentinel.reports.*": {"queue": "reports"},
    "sentinel.maintenance.*": {"queue": "maintenance"},
    "sentinel.regional.*": {"queue": "regional"},
    "sentinel.media.*": {"queue": "media"},
    "sentinel.darkweb.*": {"queue": "darkweb"},
}

_settings = get_settings()
celery_app = Celery("sentinel", broker=_settings.celery_broker_url or _settings.redis_url)
celery_app.conf.update(
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_default_queue="default",
    task_routes=TASK_ROUTES,
    task_serializer="json",
    accept_content=["json"],
    result_backend=None,
    task_ignore_result=True,
    timezone="UTC",
    enable_utc=True,
    broker_connection_retry_on_startup=True,
    task_time_limit=1800,
    task_soft_time_limit=1500,
    worker_hijack_root_logger=False,
)


def _load_task_modules() -> dict[str, Any]:
    schedule: dict[str, Any] = {}
    for module in import_app_modules("tasks"):
        schedule.update(getattr(module, "BEAT_SCHEDULE", {}))
    return schedule


celery_app.conf.beat_schedule = _load_task_modules()


@celery_app.on_after_finalize.connect
def _refresh_beat_schedule(sender: Celery, **_: Any) -> None:
    """Collect the schedule again once every module has finished importing.

    The import-time pass above misses a ``tasks`` module that was imported before this one, because that
    module is still half-initialised at that point. ``celery worker`` and ``celery beat`` finalize the app
    before they read ``beat_schedule``, so this pass always sees complete modules.
    """
    sender.conf.beat_schedule = _load_task_modules()
