/** Module 8 (Central Asia threat feed): form rules shared by the regional pages (mirrors backend validation). */
import type { Query } from "./api";
import type {
  RegionalCategory,
  RegionalCountry,
  RegionalConnector,
  RegionalIncident,
  RegionalMedia,
  RegionalReviewStatus,
  Severity,
  SummarySource,
  TermKind,
} from "./types";

/** backend/app/models/regional.py LEGAL_REF_PATTERN, 2-64 characters */
export const LEGAL_REF_RE = /^[A-Za-z0-9][A-Za-z0-9 ._:/#()-]*$/;
export const SOURCE_KEY_RE = /^[a-z0-9][a-z0-9_]{0,47}$/;
/** Telegram usernames: a-z (case-insensitive), 0-9 and underscores, 5-32 characters (core.telegram.org). */
export const TELEGRAM_USERNAME_RE = /^[A-Za-z0-9_]{5,32}$/;
export const TELEGRAM_CONNECTORS: readonly RegionalConnector[] = ["telegram_web", "telegram_mtproto"];
export const ONION_V3_RE = /^http:\/\/[a-z2-7]{56}\.onion\/?$/;
/** Publication policy locked to "never" (backend app/regional/registry.py LOCKED_POLICY_CONNECTORS; else 409). */
export const LOCKED_POLICY_CONNECTORS: readonly RegionalConnector[] = ["ransomwarelive", "onion"];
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

/** Optional selector profile of an html or onion source (CSS selectors; empty fields are left out). */
export interface SelectorProfile {
  group?: string;
  list_paths?: string;
  item_selector?: string;
  title_selector?: string;
  victim_selector?: string;
  link_selector?: string;
  date_selector?: string;
  summary_selector?: string;
}

/** The onion list paths typed one per line (or comma separated); "/" when none. */
export function parseListPaths(text: string | undefined): string[] {
  const paths = (text ?? "").split(/[\n,]/).map((p) => p.trim()).filter(Boolean);
  return paths.length ? [...new Set(paths)] : ["/"];
}

export function listPathsError(text: string | undefined): string | null {
  const paths = parseListPaths(text);
  if (paths.length > 10) return "At most 10 paths";
  return paths.every((p) => /^\/(?!\/)/.test(p)) ? null : "Each path starts with a single /";
}

function selectors(profile: SelectorProfile | undefined, keys: (keyof SelectorProfile)[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of keys) {
    const v = profile?.[k]?.trim();
    if (v) out[k] = v;
  }
  return out;
}

const HTML_SELECTORS: (keyof SelectorProfile)[] = ["item_selector", "title_selector", "link_selector", "date_selector", "summary_selector"];
const ONION_SELECTORS: (keyof SelectorProfile)[] = ["group", "item_selector", "victim_selector", "title_selector", "date_selector", "summary_selector"];

/** The connector config the create form builds from its "target" field and, for html and onion, the selector profile. */
export function buildConfig(connector: RegionalConnector, target: string, countries: string[], profile?: SelectorProfile): Record<string, unknown> {
  const t = target.trim();
  switch (connector) {
    case "rss":
      return { url: t };
    case "html":
      return { url: t, ...selectors(profile, HTML_SELECTORS) };
    case "gdelt":
      return { query: t, countries: countries.length ? countries : [...GDELT_FIPS] };
    case "ransomwarelive":
      return { countries };
    case "telegram_web":
    case "telegram_mtproto":
      return { username: telegramUsername(t) };
    case "onion":
      return { base_url: t, list_paths: parseListPaths(profile?.list_paths), ...selectors(profile, ONION_SELECTORS) };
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
      return TELEGRAM_USERNAME_RE.test(telegramUsername(t))
        ? null
        : "A public channel username: letters, digits and _ (5-32 characters)";
    case "onion":
      return ONION_V3_RE.test(t) ? null : "An http://<56 characters>.onion v3 address";
  }
}

export function targetLabel(connector: RegionalConnector): string {
  return { rss: "Feed URL", html: "Page URL", gdelt: "Query", ransomwarelive: "Countries only", telegram_web: "Channel username", telegram_mtproto: "Channel username", onion: "Onion address" }[connector];
}

export function isTelegram(connector: string | null | undefined): boolean {
  return TELEGRAM_CONNECTORS.includes(connector as RegionalConnector);
}

/** Onion leak-site listings (stage 6): read over Tor by the darkweb worker, never published, never sent to an LLM. */
export function isOnion(connector: string | null | undefined): boolean {
  return connector === "onion";
}

export function isPolicyLocked(connector: string | null | undefined): boolean {
  return LOCKED_POLICY_CONNECTORS.includes(connector as RegionalConnector);
}

/** The source type a connector requires (Telegram channel, onion site), or null when any type is allowed. */
export function requiredSourceType(connector: RegionalConnector): "telegram_channel" | "onion_site" | null {
  return isTelegram(connector) ? "telegram_channel" : isOnion(connector) ? "onion_site" : null;
}

/** "@name", "name" or "https://t.me/name" -> "name" (private invite links are not accepted here). */
export function telegramUsername(value: string): string {
  return value.trim().replace(/^https:\/\/t\.me\//, "").replace(/^@/, "");
}

/** The message link of a Telegram item, only when it really is a t.me message URL. */
export function telegramMessageLink(url: string | null | undefined): string | null {
  return url && /^https:\/\/t\.me\/[A-Za-z0-9_]{5,32}\/\d+$/.test(url) ? url : null;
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

// ---------- Stage 2: incidents, classification and the local LLM ----------

/** CVE identifiers accepted by the vulnerabilities page's ?cve= parameter. */
export const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
/** backend/app/regional/schemas.py ModelName */
export const MODEL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]*$/;
export const MAX_DAILY_CALLS = 20000;
export const INCIDENT_SEARCH_MAX = 200;
/** backend/app/models/regional.py MAX_NOTE */
export const REVIEW_NOTE_MAX = 500;

/** Normalizes a ?cve= value; null unless it is a well-formed CVE id. */
export function cveParam(raw: string | null | undefined): string | null {
  const v = (raw ?? "").trim().toUpperCase();
  return CVE_RE.test(v) ? v : null;
}

/** Link from an incident to the vulnerabilities page with that CVE's drawer open. */
export function vulnHref(cve: string): string {
  return `/vulnerabilities?cve=${encodeURIComponent(cve)}`;
}

/** Incident confidence (0..1) as a whole percent, e.g. 0.6 -> "60%". */
export function confidencePercent(confidence: number | null | undefined): string {
  if (confidence == null || !Number.isFinite(confidence)) return "—";
  return `${Math.round(Math.min(1, Math.max(0, confidence)) * 100)}%`;
}

/** Countries of an incident; global-critical incidents without a country read "Global". */
export function incidentCountries(i: Pick<RegionalIncident, "countries" | "global_critical">): string {
  if (i.countries.length) return i.countries.join(", ");
  return i.global_critical ? "Global" : "—";
}

export function incidentSources(i: Pick<RegionalIncident, "source_count" | "independent_source_count">): string {
  return `${i.source_count} (${i.independent_source_count} independent)`;
}

export function summarySourceLabel(source: SummarySource | null | undefined): string {
  switch (source) {
    case "llm":
      return "LLM";
    case "template":
      return "template";
    case "analyst":
      return "analyst";
    default:
      return "unknown";
  }
}

/** "rules" or "llm:<model>" -> a short label. */
export function classifierLabel(classifier: string | null | undefined): string {
  if (!classifier) return "—";
  return classifier.startsWith("llm:") ? `LLM ${classifier.slice(4)}` : classifier;
}


export interface IncidentFilterState {
  country: RegionalCountry | "";
  category: RegionalCategory | "";
  severity: Severity | "";
  source: string;
  reviewStatus: RegionalReviewStatus | "";
  globalCritical: "" | "true" | "false";
  q: string;
}

/** Query for GET /regional/incidents; empty or invalid filters are left to the backend defaults. */
export function incidentQuery(f: IncidentFilterState): Query {
  const q = f.q.trim();
  const source = f.source.trim();
  return {
    country: f.country || undefined,
    category: f.category || undefined,
    severity: f.severity || undefined,
    source: SOURCE_KEY_RE.test(source) ? source : undefined,
    review_status: f.reviewStatus || undefined,
    global_critical: f.globalCritical || undefined,
    q: q ? q.slice(0, INCIDENT_SEARCH_MAX) : undefined,
  };
}

/** Borderline region score: an integer 1..100 that does not exceed the minimum score. */
export function borderlineError(borderline: number, min: number): string | null {
  if (!Number.isInteger(borderline) || borderline < 1 || borderline > 100) return "1-100";
  if (Number.isInteger(min) && borderline > min) return "Must not exceed the region score threshold";
  return null;
}

/** Empty means the server default model. */
export function modelNameError(value: string): string | null {
  const v = value.trim();
  if (!v) return null;
  if (v.length > 100) return "At most 100 characters";
  return MODEL_NAME_RE.test(v) ? null : "Letters, digits and . _ : / - only, starting with a letter or digit";
}

export function maxDailyCallsError(n: number): string | null {
  return Number.isInteger(n) && n >= 1 && n <= MAX_DAILY_CALLS ? null : `1-${MAX_DAILY_CALLS}`;
}

// --------------------------------------------------------------------------- publishing (stage 3)

/** Bot token from @BotFather: <bot id>:<key> (the backend checks the same shape). */
export const TELEGRAM_BOT_TOKEN_RE = /^\d{3,20}:[A-Za-z0-9_-]{20,100}$/;
/** A channel: @username (5-32 characters) or its numeric -100... id. */
export const TELEGRAM_CHAT_ID_RE = /^(@[A-Za-z][A-Za-z0-9_]{3,30}[A-Za-z0-9]|-100\d{5,16})$/;
export const SUMMARY_MIN = 10;
export const SUMMARY_MAX = 1200;

export function chatIdError(value: string): string | null {
  return TELEGRAM_CHAT_ID_RE.test(value.trim()) ? null : "A channel @username or its -100… id";
}

export function botTokenError(value: string): string | null {
  return TELEGRAM_BOT_TOKEN_RE.test(value) ? null : "A bot token from @BotFather (<bot id>:<key>)";
}

export function summaryError(value: string): string | null {
  const v = value.trim();
  if (v.length < SUMMARY_MIN) return `At least ${SUMMARY_MIN} characters`;
  if (v.length > SUMMARY_MAX) return `At most ${SUMMARY_MAX} characters`;
  if (/[\u0000-\u0009\u000b-\u001f]/.test(v)) return "No control characters";
  return null;
}

const DECISION_LABELS: Record<string, string> = {
  auto: "Automatic",
  auto_labeled: "Automatic, labelled unverified",
  review: "Needs review",
  never: "Never published",
};

export function decisionLabel(decision: string | null | undefined): string {
  return decision ? DECISION_LABELS[decision] ?? decision : "Not evaluated";
}

/** The toast after an approval (POST /regional/incidents/{id}/publish → scheduled). */
export function scheduledMessage(scheduled: "post" | "digest" | "held" | "none"): string {
  switch (scheduled) {
    case "post":
      return "Approved: it will be posted within a minute";
    case "digest":
      return "Approved: it goes into the next daily digest";
    case "held":
      return "Approved. Nothing is sent while publishing is off or no feed channel is enabled; it goes out once both are on, while the incident is under 72 hours old";
    default:
      return "Approved, but it will not be sent: the incident is older than 72 hours, or it is below the immediate threshold and the daily digest is off";
  }
}

// ---------- image analysis (stage 5) ----------

/** "defacement", "screenshot leak claim", ...; "image" until a kind is known. */
export function imageKindLabel(kind: string | null | undefined): string {
  return kind ? kind.replace(/_/g, " ") : "image";
}

/** "JPEG 1200×800": the original's format and size (never a URL or a path). */
export function imageSummary(m: Pick<RegionalMedia, "mime" | "width" | "height">): string {
  const format = m.mime.replace(/^image\//, "").toUpperCase();
  return m.width && m.height ? `${format} ${m.width}×${m.height}` : format;
}
