/**
 * Display preferences: theme, table density and the sidebar width.
 *
 * They are stored in first-party cookies (not localStorage) so the server can stamp them on <html> before the
 * first paint: no flash of the wrong theme and no inline script, which the CSP would refuse. The cookies hold a
 * single word each, nothing about the user, and are never sent anywhere but this origin.
 */
export const THEMES = ["system", "dark", "light"] as const;
export type Theme = (typeof THEMES)[number];
export const DENSITIES = ["comfortable", "compact"] as const;
export type Density = (typeof DENSITIES)[number];
export const NAV_MODES = ["full", "rail"] as const;
export type NavMode = (typeof NAV_MODES)[number];

export interface Prefs {
  theme: Theme;
  density: Density;
  nav: NavMode;
}

export const DEFAULT_PREFS: Prefs = { theme: "system", density: "comfortable", nav: "full" };

export const PREF_COOKIES = { theme: "sentinel_theme", density: "sentinel_density", nav: "sentinel_nav" } as const;

const oneOf = <T extends string>(allowed: readonly T[], value: string | undefined, fallback: T): T =>
  (allowed as readonly string[]).includes(value ?? "") ? (value as T) : fallback;

/** Preferences from cookie values; anything unknown falls back to the default (cookies are user-controlled). */
export function parsePrefs(get: (name: string) => string | undefined): Prefs {
  return {
    theme: oneOf(THEMES, get(PREF_COOKIES.theme), DEFAULT_PREFS.theme),
    density: oneOf(DENSITIES, get(PREF_COOKIES.density), DEFAULT_PREFS.density),
    nav: oneOf(NAV_MODES, get(PREF_COOKIES.nav), DEFAULT_PREFS.nav),
  };
}

/** The <html> attributes of a preference set; "system" and the defaults stamp nothing. */
export function htmlAttributes(prefs: Prefs): Record<string, string> {
  const out: Record<string, string> = {};
  if (prefs.theme !== "system") out["data-theme"] = prefs.theme;
  if (prefs.density !== "comfortable") out["data-density"] = prefs.density;
  if (prefs.nav !== "full") out["data-nav"] = prefs.nav;
  return out;
}

export function prefCookie(name: string, value: string): string {
  return `${name}=${value}; Path=/; Max-Age=31536000; SameSite=Lax`;
}
