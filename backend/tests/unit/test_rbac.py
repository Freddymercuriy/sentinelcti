import uuid

from app.security.rbac import PERMISSIONS, Principal, Role, permissions_for


def test_viewer_is_read_only():
    perms = permissions_for({Role.viewer})
    assert perms
    assert all(p.endswith(":read") for p in perms)
    assert "exposures:read_pii" not in perms


def test_admin_has_every_permission():
    assert permissions_for({Role.admin}) == set(PERMISSIONS)


def test_analyst_cannot_manage_secrets_audit_or_sensitive_data():
    perms = permissions_for({Role.analyst})
    for denied in (
        "integrations:write",
        "audit:read",
        "exposures:read_sensitive",
        "exposures:reset_bulk",
        "exposures:accept_risk",
        "channels:write",
        "assets:write",
        "retention:write",
    ):
        assert denied not in perms
    for allowed in ("iocs:write", "alerts:write", "rules:write", "exposures:reset", "exposures:read_pii", "feeds:run"):
        assert allowed in perms


def test_service_reader_is_limited_to_machine_read_scopes():
    assert permissions_for({Role.service_reader}) == {"iocs:read", "iocs:export", "alerts:read"}


def test_roles_combine():
    assert permissions_for({Role.viewer, Role.analyst}) == permissions_for({Role.viewer}) | permissions_for(
        {Role.analyst}
    )


def test_principal_permission_check():
    p = Principal.for_user(user_id=uuid.uuid4(), subject="s", display="Ann", roles={Role.viewer}, session_id="x")
    assert p.has("alerts:read")
    assert not p.has("alerts:write")
    assert p.kind == "user"


def test_regional_permissions_follow_the_module_8_matrix():
    expected = {
        "regional:read": {Role.admin, Role.analyst, Role.viewer},
        "regional:review": {Role.admin, Role.analyst},
        "regional:dictionary": {Role.admin, Role.analyst},
        "regional:configure": {Role.admin},
    }
    assert {perm: set(PERMISSIONS[perm]) for perm in expected} == expected
