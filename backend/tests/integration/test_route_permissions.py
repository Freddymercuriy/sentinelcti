"""Deny-by-default guard: every API route must declare a permission, ``authenticated()`` or ``public()``."""

from fastapi.routing import APIRoute, iter_route_contexts

from app.main import create_app
from app.security.rbac import PERMISSIONS

PUBLIC_ALLOWLIST = {
    "/api/health/live",
    "/api/health/ready",
    "/api/auth/login",
    "/api/auth/callback",
}


def _api_routes(app):
    """Every API route with its full path. In FastAPI 0.165 ``app.routes`` holds each included router as one
    ``_IncludedRouter`` entry, so a plain ``isinstance(route, APIRoute)`` scan sees none of the API routes."""
    for ctx in iter_route_contexts(app.routes):
        route = ctx.original_route
        if isinstance(route, APIRoute):
            yield ctx.path, ctx.methods or route.methods, route


def test_the_route_scan_sees_the_versioned_api():
    paths = {path for path, _, _ in _api_routes(create_app())}
    assert len(paths) > 50
    assert {"/api/v1/regional/incidents", "/api/v1/feeds", "/api/auth/login"} <= paths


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
    for path, methods, route in _api_routes(app):
        perms, public, authenticated = _markers(route)
        if not (perms or public or authenticated):
            missing.append(f"{sorted(methods)} {path}")
    assert missing == [], "routes without access control: " + ", ".join(missing)


def test_only_allowlisted_routes_are_public():
    app = create_app()
    public_routes = {path for path, _, route in _api_routes(app) if _markers(route)[1]}
    assert public_routes <= PUBLIC_ALLOWLIST, public_routes - PUBLIC_ALLOWLIST


def test_route_permissions_exist_in_the_matrix():
    app = create_app()
    for path, _, route in _api_routes(app):
        perms, _, _ = _markers(route)
        assert perms <= set(PERMISSIONS), (path, perms)


def test_regional_stage_2_routes_use_the_documented_permissions():
    app = create_app()
    expected = {
        ("GET", "/api/v1/regional/incidents"): {"regional:read"},
        ("GET", "/api/v1/regional/incidents/{incident_id}"): {"regional:read"},
        ("POST", "/api/v1/regional/incidents/{incident_id}/review"): {"regional:review"},
        ("GET", "/api/v1/regional/llm/status"): {"regional:configure"},
        ("PUT", "/api/v1/regional/settings"): {"regional:configure"},
    }
    found = {
        (method, path): _markers(route)[0]
        for path, methods, route in _api_routes(app)
        for method in methods
        if (method, path) in expected
    }
    assert found == expected


def test_regional_stage_4_routes_use_the_documented_permissions():
    app = create_app()
    expected = {("GET", "/api/v1/regional/telegram/status"): {"regional:configure"}}
    found = {
        (method, path): _markers(route)[0]
        for path, methods, route in _api_routes(app)
        for method in methods
        if (method, path) in expected
    }
    assert found == expected


def test_regional_stage_3_routes_use_the_documented_permissions():
    app = create_app()
    expected = {
        ("GET", "/api/v1/regional/review"): {"regional:review"},
        ("POST", "/api/v1/regional/incidents/{incident_id}/publish"): {"regional:review"},
        ("POST", "/api/v1/regional/incidents/{incident_id}/reject"): {"regional:review"},
        ("POST", "/api/v1/regional/incidents/{incident_id}/edit-summary"): {"regional:review"},
        ("GET", "/api/v1/regional/publications"): {"regional:read"},
        ("PUT", "/api/v1/regional/settings/publishing"): {"regional:configure"},
    }
    found = {
        (method, path): _markers(route)[0]
        for path, methods, route in _api_routes(app)
        for method in methods
        if (method, path) in expected
    }
    assert found == expected


def test_regional_stage_5_routes_use_the_documented_permissions():
    app = create_app()
    expected = {
        ("GET", "/api/v1/regional/items/{item_id}"): {"regional:read"},
        ("PUT", "/api/v1/regional/settings/media"): {"regional:configure"},
    }
    found = {
        (method, path): _markers(route)[0]
        for path, methods, route in _api_routes(app)
        for method in methods
        if (method, path) in expected
    }
    assert found == expected


def test_regional_stage_7_routes_use_the_documented_permissions():
    app = create_app()
    expected = {("GET", "/api/v1/regional/overview"): {"regional:read"}}
    found = {
        (method, path): _markers(route)[0]
        for path, methods, route in _api_routes(app)
        for method in methods
        if (method, path) in expected
    }
    assert found == expected
