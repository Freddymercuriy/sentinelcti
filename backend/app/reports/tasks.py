"""Celery tasks of the reports module (thin wrappers; test ``app.reports.service`` directly).

* ``sentinel.reports.schedule`` (beat, every 60 s): due definitions + stale pending reports.
* ``sentinel.reports.generate(report_id)``: ad-hoc reports requested through ``POST /reports/generate``.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.reports import service
from app.workers.runtime import run_async

# Defined before the Celery app is imported (see app/intel/tasks.py): celery_app collects BEAT_SCHEDULE on import.
BEAT_SCHEDULE: dict[str, dict[str, Any]] = {
    "reports-schedule": {"task": "sentinel.reports.schedule", "schedule": 60.0, "options": {"expires": 55}},
}

from app.workers.celery_app import celery_app  # noqa: E402


@celery_app.task(name="sentinel.reports.schedule", ignore_result=True)
def schedule_reports() -> list[str]:
    return [str(i) for i in run_async(service.run_schedule())]


@celery_app.task(name="sentinel.reports.generate", ignore_result=True)
def generate(report_id: str) -> str | None:
    return run_async(service.generate_report(report_id))


def enqueue_generate(report_id: uuid.UUID | str) -> None:
    """Seam for request handlers (tests monkeypatch it; the test broker is unreachable)."""
    generate.delay(str(report_id))
