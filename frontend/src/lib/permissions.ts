/** Permission strings from backend/app/security/rbac.py (the matrix is final). */
export const PERMISSIONS = [
  "iocs:read",
  "iocs:write",
  "iocs:export",
  "allowlist:write",
  "vulns:read",
  "vulns:write",
  "feeds:read",
  "feeds:run",
  "feeds:configure",
  "attack:read",
  "regional:read",
  "regional:review",
  "regional:dictionary",
  "regional:configure",
  "assets:read",
  "assets:write",
  "integrations:read",
  "integrations:write",
  "exposures:read",
  "exposures:read_pii",
  "exposures:read_sensitive",
  "exposures:workflow",
  "exposures:reset",
  "exposures:reset_bulk",
  "exposures:accept_risk",
  "exposures:check",
  "alerts:read",
  "alerts:write",
  "rules:read",
  "rules:write",
  "channels:read",
  "channels:write",
  "reports:read",
  "reports:write",
  "dashboard:read",
  "audit:read",
  "audit:verify",
  "privacy:read",
  "retention:write",
  "users:read",
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export interface MeUser {
  id: string;
  kind: string;
  display_name: string;
  email: string | null;
}

/** GET /api/auth/me */
export interface Me {
  user: MeUser;
  roles: string[];
  permissions: string[];
  csrf_token: string;
  session_expires_at: string | null;
  idle_timeout_seconds: number | null;
}

export function can(me: Me | null | undefined, perm: Permission): boolean {
  return !!me && me.permissions.includes(perm);
}

export function canAll(me: Me | null | undefined, perms: readonly Permission[]): boolean {
  return !!me && perms.every((p) => me.permissions.includes(p));
}

export function canAny(me: Me | null | undefined, perms: readonly Permission[]): boolean {
  return !!me && perms.some((p) => me.permissions.includes(p));
}

export function isAdmin(me: Me | null | undefined): boolean {
  return !!me && me.roles.includes("admin");
}
