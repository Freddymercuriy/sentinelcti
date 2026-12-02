"""``scripts/e2e_login.py`` (``make e2e``) covers every Module 8 page and the analyst's read API.

Checked without a stack: the script's lists against the frontend page files and the API's route permissions, so
a new regional page or endpoint cannot silently miss the end-to-end smoke. The script itself runs only against a
started dev stack (docs/STEP_BY_STEP.md).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
from fastapi.routing import APIRoute, iter_route_contexts

from app.main import create_app

ROOT = Path(__file__).resolve().parents[3]
PAGES = ROOT / "frontend" / "src" / "app"


@pytest.fixture(scope="module")
def script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("e2e_login", ROOT / "scripts" / "e2e_login.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # constants and functions only: nothing runs at import time
    return module


def static_regional_pages() -> set[str]:
    pages = set()
    for page in (PAGES / "regional").rglob("page.tsx"):
        route = "/" + page.parent.relative_to(PAGES).as_posix()
        if "[" not in route:  # dynamic routes (the incident page) are checked with a real id
            pages.add(route)
    return pages


def regional_get_permissions() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for ctx in iter_route_contexts(create_app().routes):
        route = ctx.original_route
        if isinstance(route, APIRoute) and "GET" in (ctx.methods or route.methods):
            if ctx.path.startswith("/api/v1/regional/") and "{" not in ctx.path:
                stack = [route.dependant]
                perms: set[str] = set()
                while stack:
                    dependant = stack.pop()
                    for dep in dependant.dependencies:
                        if permission := getattr(dep.call, "__sentinel_permission__", None):
                            perms.add(permission)
                        stack.append(dep)
                out[ctx.path.removeprefix("/api/v1/regional/")] = perms
    return out


def test_every_static_regional_page_is_checked(script):
    assert static_regional_pages() == set(script.REGIONAL_PAGES)


def test_the_analyst_api_checks_cover_every_static_regional_get(script):
    permissions = regional_get_permissions()
    assert set(script.REGIONAL_API) | set(script.REGIONAL_ADMIN_ONLY) == set(permissions)
    for path in script.REGIONAL_API:
        assert permissions[path] <= {"regional:read", "regional:review"}, path  # an analyst holds both
    for path in script.REGIONAL_ADMIN_ONLY:
        assert permissions[path] == {"regional:configure"}, path  # the analyst must get 403
