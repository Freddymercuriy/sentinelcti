"""Plug-in discovery so modules never have to edit shared registries.

Each top-level package under ``app`` may provide optional modules:
  * ``app/<pkg>/tasks.py``     Celery tasks (+ optional ``BEAT_SCHEDULE`` dict)
  * ``app/<pkg>/handlers.py``  outbox event handlers (register with ``app.core.events.on``)
  * ``app/<pkg>/seeds.py``     ``async def apply(conn)`` idempotent reference data
API routers are discovered separately from ``app/api/v1/*.py`` (module-level ``router``).
"""

from __future__ import annotations

import importlib
import pkgutil
from types import ModuleType

import app

_SKIP = {"api", "models", "tests"}


def app_packages() -> list[str]:
    return sorted(m.name for m in pkgutil.iter_modules(app.__path__) if m.ispkg and m.name not in _SKIP)


def import_app_modules(suffix: str) -> list[ModuleType]:
    modules: list[ModuleType] = []
    for pkg in app_packages():
        name = f"app.{pkg}.{suffix}"
        try:
            modules.append(importlib.import_module(name))
        except ModuleNotFoundError as exc:
            if exc.name != name:
                raise
    return modules
