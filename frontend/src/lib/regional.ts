/** Module 8 (Central Asia threat feed): form rules shared by the regional pages (mirrors backend validation). */
import type { RegionalConnector, TermKind } from "./types";

/** backend/app/models/regional.py LEGAL_REF_PATTERN, 2-64 characters */
export const LEGAL_REF_RE = /^[A-Za-z0-9][A-Za-z0-9 ._:/#()-]*$/;
export const SOURCE_KEY_RE = /^[a-z0-9][a-z0-9_]{0,47}$/;
export const TELEGRAM_CHANNEL_RE = /^[A-Za-z][A-Za-z0-9_]{3,31}$/;
export const ONION_V3_RE = /^http:\/\/[a-z2-7]{56}\.onion\/?$/;
export const GDELT_FIPS = ["UZ", "KZ", "KG", "TI", "TX"] as const;
export const SOURCED_KINDS: readonly TermKind[] = ["actor", "campaign"];

export function legalRefError(value: string): string | null {
  const v = value.trim();
  if (!v) return "A legal reference is required";
  if (v.length < 2 || v.length > 64) return "2-64 characters";
  if (!LEGAL_REF_RE.test(v)) return "Letters, digits, spaces and . _ : / # ( ) - only";
  return null;
}

export function sourceKeyError(value: string): string | null {
  return SOURCE_KEY_RE.test(value) ? null : "Lowercase letters, digits and _ (max 48), starting with a letter or digit";
}

export function httpsUrlError(value: string): string | null {
  try {
    const u = new URL(value);
    if (u.protocol !== "https:") return "Must be an https URL";
    if (u.username || u.password) return "No credentials in the URL";
    return null;
  } catch {
    return "Not a valid URL";
  }
}

/** The connector config the create form builds from its single "target" field (advanced options come later). */
export function buildConfig(connector: RegionalConnector, target: string, countries: string[]): Record<string, unknown> {
  const t = target.trim();
  switch (connector) {
    case "rss":
    case "html":
      return { url: t };
    case "gdelt":
      return { query: t, countries: countries.length ? countries : [...GDELT_FIPS] };
    case "ransomwarelive":
      return { countries };
    case "telegram_web":
    case "telegram_mtproto":
      return { channel: t.replace(/^@/, "") };
    case "onion":
      return { base_url: t, list_paths: ["/"] };
  }
}

export function targetError(connector: RegionalConnector, target: string): string | null {
  const t = target.trim();
  switch (connector) {
    case "rss":
    case "html":
      return httpsUrlError(t);
    case "gdelt":
      return t && t.length <= 200 ? null : "A query of at most 200 characters";
    case "ransomwarelive":
      return null;
    case "telegram_web":
    case "telegram_mtproto":
      return TELEGRAM_CHANNEL_RE.test(t.replace(/^@/, "")) ? null : "A public channel username (5-32 characters)";
    case "onion":
      return ONION_V3_RE.test(t) ? null : "An http://<56 characters>.onion v3 address";
  }
}

export function targetLabel(connector: RegionalConnector): string {
  return { rss: "Feed URL", html: "Page URL", gdelt: "Query", ransomwarelive: "Countries only", telegram_web: "Channel", telegram_mtproto: "Channel", onion: "Onion address" }[connector];
}

export function sourceRefError(kind: TermKind, sourceRef: string): string | null {
  return SOURCED_KINDS.includes(kind) && !sourceRef.trim() ? "Actors and campaigns need the published report that names them" : null;
}

/** Placeholder labels counted by the backend masker (redaction_counts). */
export function redactionSummary(counts: Record<string, number>): string {
  const parts = Object.entries(counts)
    .filter(([, n]) => n > 0)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, n]) => `${n} ${k.replace(/_/g, " ")}`);
  return parts.length ? `masked: ${parts.join(", ")}` : "";
}
