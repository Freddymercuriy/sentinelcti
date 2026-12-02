"""Role-based access control. The permission matrix is code (reviewed in PRs), see ARCHITECTURE.md §4.1.

Every API route must depend on ``require("<permission>")`` or ``public()`` (enforced by a test that walks
all routes), so a new endpoint without a decision fails CI instead of being silently open.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal


class Role(StrEnum):
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"
    service_reader = "service_reader"


_A, _N, _V, _S = Role.admin, Role.analyst, Role.viewer, Role.service_reader

PERMISSIONS: dict[str, frozenset[Role]] = {
    # threat intelligence
    "iocs:read": frozenset({_A, _N, _V, _S}),
    "iocs:write": frozenset({_A, _N}),
    "iocs:export": frozenset({_A, _N, _S}),
    "allowlist:write": frozenset({_A, _N}),
    "vulns:read": frozenset({_A, _N, _V}),
    "vulns:write": frozenset({_A, _N}),
    "feeds:read": frozenset({_A, _N, _V}),
    "feeds:run": frozenset({_A, _N}),
    "feeds:configure": frozenset({_A}),
    "attack:read": frozenset({_A, _N, _V}),
    # regional threat feed (Module 8, Central Asia)
    "regional:read": frozenset({_A, _N, _V}),
    "regional:review": frozenset({_A, _N}),
    "regional:dictionary": frozenset({_A, _N}),
    "regional:configure": frozenset({_A}),
    # assets & integrations
    "assets:read": frozenset({_A, _N, _V}),
    "assets:write": frozenset({_A}),
    "integrations:read": frozenset({_A}),
    "integrations:write": frozenset({_A}),
    # breach exposure
    "exposures:read": frozenset({_A, _N, _V}),
    "exposures:read_pii": frozenset({_A, _N}),
    "exposures:read_sensitive": frozenset({_A}),
    "exposures:workflow": frozenset({_A, _N}),
    "exposures:reset": frozenset({_A, _N}),
    "exposures:reset_bulk": frozenset({_A}),
    "exposures:accept_risk": frozenset({_A}),
    "exposures:check": frozenset({_A, _N}),
    # alerting & reporting
    "alerts:read": frozenset({_A, _N, _V, _S}),
    "alerts:write": frozenset({_A, _N}),
    "rules:read": frozenset({_A, _N, _V}),
    "rules:write": frozenset({_A, _N}),
    "channels:read": frozenset({_A, _N}),
    "channels:write": frozenset({_A}),
    "reports:read": frozenset({_A, _N, _V}),
    "reports:write": frozenset({_A, _N}),
    "dashboard:read": frozenset({_A, _N, _V}),
    # governance
    "audit:read": frozenset({_A}),
    "audit:verify": frozenset({_A}),
    "privacy:read": frozenset({_A}),
    "retention:write": frozenset({_A}),
    "users:read": frozenset({_A, _N}),
}


def parse_roles(values: Iterable[str]) -> set[Role]:
    return {Role(v) for v in values if v in Role._value2member_map_}


def permissions_for(roles: Iterable[Role | str]) -> set[str]:
    role_set = parse_roles(str(r) for r in roles)
    return {perm for perm, allowed in PERMISSIONS.items() if role_set & allowed}


@dataclass(frozen=True)
class Principal:
    kind: Literal["user", "service"]
    subject: str
    display: str
    roles: frozenset[Role]
    permissions: frozenset[str]
    user_id: uuid.UUID | None = None
    session_id: str | None = None
    client_id: str | None = None

    @classmethod
    def for_user(
        cls, *, user_id: uuid.UUID, subject: str, display: str, roles: Iterable[Role | str], session_id: str | None
    ) -> Principal:
        role_set = frozenset(parse_roles(str(r) for r in roles))
        return cls(
            kind="user",
            subject=subject,
            display=display,
            roles=role_set,
            permissions=frozenset(permissions_for(role_set)),
            user_id=user_id,
            session_id=session_id,
        )

    @classmethod
    def for_service(cls, *, client_id: str, subject: str, roles: Iterable[Role | str]) -> Principal:
        role_set = frozenset(parse_roles(str(r) for r in roles))
        return cls(
            kind="service",
            subject=subject,
            display=f"service:{client_id}",
            roles=role_set,
            permissions=frozenset(permissions_for(role_set)),
            client_id=client_id,
        )

    def has(self, permission: str) -> bool:
        return permission in self.permissions

    @property
    def actor_id(self) -> str:
        return str(self.user_id) if self.user_id else f"client:{self.client_id}"
