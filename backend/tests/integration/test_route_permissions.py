"""Deny-by-default guard: every API route must declare a permission, ``authenticated()`` or ``public()``."""

from fastapi.routing import APIRoute

from app.main import create_app
from app.security.rbac import PERMISSIONS

PUBLIC_ALLOWLIST = {
    "/api/health/live",
    "/api/health/ready",
    "/api/auth/login",
    "/api/auth/callback",
}


def _calls(dependant):
    for dep in dependant.dependencies:
        yield dep.call
        yield from _calls(dep)


def _markers(route):
    calls = list(_calls(route.dependant))
    perms = {getattr(c, "__sentinel_permission__", None) for c in calls} - {None}
    public = any(getattr(c, "__sentinel_public__", False) for c in calls)
    authenticated = any(getattr(c, "__sentinel_authenticated__", False) for c in calls)
    return perms, public, authenticated


def test_every_route_declares_access_control():
    app = create_app()
    missing = []
    for route in app.routes:
        if isinstance(route, APIRoute):
            perms, public, authenticated = _markers(route)
            if not (perms or public or authenticated):
                missing.append(f"{sorted(route.methods)} {route.path}")
    assert missing == [], "routes without access control: " + ", ".join(missing)


def test_only_allowlisted_routes_are_public():
    app = create_app()
    public_routes = {route.path for route in app.routes if isinstance(route, APIRoute) and _markers(route)[1]}
    assert public_routes <= PUBLIC_ALLOWLIST, public_routes - PUBLIC_ALLOWLIST


def test_route_permissions_exist_in_the_matrix():
    app = create_app()
    for route in app.routes:
        if isinstance(route, APIRoute):
            perms, _, _ = _markers(route)
            assert perms <= set(PERMISSIONS), (route.path, perms)
