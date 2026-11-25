"""Versioned REST API. Every module in this package exposing ``router`` is mounted under ``/api/v1``.

Add an endpoint group by creating ``app/api/v1/<name>.py`` with ``router = APIRouter(prefix="/<name>")``;
no shared file needs editing. Every route must declare ``require(...)``/``authenticated()``/``public()``.
"""

from __future__ import annotations

import importlib
import pkgutil

from fastapi import APIRouter


def discover_routers() -> list[APIRouter]:
    routers: list[APIRouter] = []
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
        if info.name.startswith("_"):
            continue
        module = importlib.import_module(f"{__name__}.{info.name}")
        router = getattr(module, "router", None)
        if isinstance(router, APIRouter):
            routers.append(router)
    return routers
