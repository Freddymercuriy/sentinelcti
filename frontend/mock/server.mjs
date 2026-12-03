// SentinelCTI mock API: dependency-free Node HTTP server implementing every endpoint in docs/API.md.
//   MOCK_ROLE=admin|analyst|viewer (default admin) drives /api/auth/me permissions and 403s.
//   Unsafe methods require X-CSRF-Token (403 csrf_failed). Lists use opaque keyset-style cursors.
//   GET /api/v1/stream emits a synthetic alert every few seconds.
import http from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { pathToFileURL } from "node:url";
import * as DB from "./data.mjs";

const { NOW, iso, D, H, uuid, sevFromScore } = DB;

const ALL = ["admin", "analyst", "viewer", "service_reader"];
const AN = ["admin", "analyst"];
const ANV = ["admin", "analyst", "viewer"];
const AD = ["admin"];
export const PERMISSIONS = {
  "iocs:read": ALL, "iocs:write": AN, "iocs:export": ["admin", "analyst", "service_reader"], "allowlist:write": AN,
  "vulns:read": ANV, "vulns:write": AN, "feeds:read": ANV, "feeds:run": AN, "feeds:configure": AD, "attack:read": ANV,
  "assets:read": ANV, "assets:write": AD, "integrations:read": AD, "integrations:write": AD,
  "exposures:read": ANV, "exposures:read_pii": AN, "exposures:read_sensitive": AD, "exposures:workflow": AN,
  "exposures:reset": AN, "exposures:reset_bulk": AD, "exposures:accept_risk": AD, "exposures:check": AN,
  "alerts:read": ALL, "alerts:write": AN, "rules:read": ANV, "rules:write": AN, "channels:read": AN, "channels:write": AD,
  "reports:read": ANV, "reports:write": AN, "dashboard:read": ANV,
  "audit:read": AD, "audit:verify": AD, "privacy:read": AD, "retention:write": AD, "users:read": AN,
  "regional:read": ANV, "regional:review": AN, "regional:dictionary": AN, "regional:configure": AD,
};
const permsFor = (role) => Object.keys(PERMISSIONS).filter((p) => PERMISSIONS[p].includes(role)).sort();

class HttpError extends Error {
  constructor(status, code, message, details, headers) {
    super(message);
    Object.assign(this, { status, code, details, headers });
  }
}
const fail = (status, code, message, details, headers) => {
  throw new HttpError(status, code, message, details, headers);
};
const notFound = (what = "Resource") => fail(404, "not_found", `${what} not found`);
const v422 = (loc, msg, type = "value_error") => fail(422, "validation_error", "Request validation failed", [{ loc, msg, type }]);

// ---------- helpers ----------
function paginate(list, q) {
  const limit = q.limit === undefined ? 50 : Number(q.limit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) v422(["query", "limit"], "Input should be between 1 and 200", "less_than_equal");
  let offset = 0;
  if (q.cursor) {
    try {
      offset = JSON.parse(Buffer.from(q.cursor, "base64url").toString()).o;
      if (!Number.isInteger(offset) || offset < 0) throw new Error();
    } catch {
      fail(422, "invalid_cursor", "Invalid pagination cursor");
    }
  }
  const items = list.slice(offset, offset + limit);
  const next = offset + limit < list.length ? Buffer.from(JSON.stringify({ o: offset + limit })).toString("base64url") : null;
  return { items, next_cursor: next };
}
const strip = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => !k.startsWith("_")));
const pickKeys = (o, keys) => Object.fromEntries(keys.map((k) => [k, o[k]]));
const byDesc = (k) => (a, b) => (a[k] < b[k] ? 1 : a[k] > b[k] ? -1 : 0);
const bool = (v) => (v === undefined ? undefined : ["true", "1", "yes", "on"].includes(String(v).toLowerCase()));
const ensureKeys = (body, allowed, base = ["body"]) => {
  if (body === null || typeof body !== "object" || Array.isArray(body)) v422(base, "Input should be an object", "model_type");
  for (const k of Object.keys(body)) if (!allowed.includes(k)) v422([...base, k], "Extra inputs are not permitted", "extra_forbidden");
};
const requireStr = (body, key, min = 1, max = 1000) => {
  const v = body[key];
  if (typeof v !== "string" || v.trim().length < min || v.length > max) v422(["body", key], `String should have between ${min} and ${max} characters`, "string_too_short");
  return v.trim();
};

// ---------- state ----------
const S = {
  role: process.env.MOCK_ROLE && ALL.includes(process.env.MOCK_ROLE) ? process.env.MOCK_ROLE : "admin",
  csrf: randomBytes(18).toString("base64url"),
  loggedIn: true,
  sessionStart: Date.now(),
};
const ME = () => {
  const u = { admin: DB.USERS[0], analyst: DB.USERS[1], viewer: DB.USERS[3], service_reader: DB.USERS[3] }[S.role];
  return {
    user: { id: u.id, kind: "user", display_name: u.display_name, email: u.email },
    roles: [S.role],
    permissions: permsFor(S.role),
    csrf_token: S.csrf,
    session_expires_at: new Date(S.sessionStart + 8 * H).toISOString().replace(/\.\d{3}Z$/, "+00:00"),
    idle_timeout_seconds: 1800,
  };
};
const can = (p) => PERMISSIONS[p]?.includes(S.role);
let auditSeq = DB.AUDIT.length;
function audit(action, target_type, target_id, details = {}, outcome = "success") {
  const prev = DB.AUDIT[DB.AUDIT.length - 1]?.hash ?? "0".repeat(64);
  const u = ME().user;
  const row = { id: ++auditSeq, ts: new Date().toISOString(), actor_type: "user", actor_id: u.id, actor_display: u.display_name, action, target_type, target_id, outcome, ip: "192.0.2.150", user_agent: "mock", request_id: randomBytes(8).toString("hex"), details };
  const full = { ...row, hash: createHash("sha256").update(prev + JSON.stringify(row)).digest("hex"), prev_hash: prev };
  DB.AUDIT.push(full);
  return full;
}

// ---------- shapes ----------
const ALERT_SUMMARY_KEYS = ["id", "title", "severity", "risk_score", "status", "event_type", "rule", "asset", "attack_techniques", "tags", "occurrences", "first_seen_at", "last_seen_at", "assignee", "created_at"];
const alertSummary = (a) => pickKeys(a, ALERT_SUMMARY_KEYS);
const IOC_SUMMARY_KEYS = ["id", "type", "value", "status", "confidence", "tlp", "first_seen", "last_seen", "expires_at", "sources", "source_count", "tags", "threat_types", "malware_families", "attack_techniques"];
const iocDetail = (i) => ({ ...pickKeys(i, IOC_SUMMARY_KEYS), base_confidence: i.base_confidence, ttl_seconds: i.ttl_seconds, attributes: Object.fromEntries(Object.entries(i.attributes).filter(([, v]) => v !== undefined)), stix: DB.stixFor(i), sightings: DB.sightingsFor(i) });
const VULN_SUMMARY_KEYS = ["cve_id", "description", "cvss_score", "cvss_severity", "cvss_version", "kev", "kev_date_added", "kev_due_date", "kev_ransomware", "published", "last_modified"];
const openMatches = (cve) => DB.MATCHES.filter((m) => m.cve_id === cve && m.status === "open").length;
const vulnSummary = (v) => ({ ...pickKeys(v, VULN_SUMMARY_KEYS), description: v.description && v.description.length > 300 ? v.description.slice(0, 299) + "…" : v.description, open_matches: openMatches(v.cve_id) });
const matchOut = (m) => { const { cve_id: _c, ...rest } = m; return rest; };
const RESTRICTED = { name: "restricted", title: "Sensitive breach (restricted)", domain: null, breach_date: null, added_date: null, pwn_count: 0, data_classes: [], is_verified: false, is_sensitive: true, is_stealer_log: false, description: null };
const breachFor = (name) => {
  const b = DB.BREACHES.find((x) => x.name === name);
  return b.is_sensitive && !can("exposures:read_sensitive") ? RESTRICTED : b;
};
const exposureOut = (e) => ({
  id: e.id, email: can("exposures:read_pii") ? e.email : e.email_masked, email_masked: e.email_masked, asset: e.asset, breach: breachFor(e.breach_name),
  status: e.status, severity: e.severity, risk_score: e.risk_score, first_detected_at: e.first_detected_at, assignee_id: e.assignee_id,
  reset_provider: e.reset_provider, reset_ref: e.reset_ref, reset_requested_at: e.reset_requested_at, reset_completed_at: e.reset_completed_at,
  accepted_until: e.accepted_until, closed_at: e.closed_at,
});
function feedOut(f) {
  const runs = DB.FEED_RUNS[f.key];
  const last = runs[0] ?? null;
  const lastSuccess = runs.find((r) => r.status === "success" || r.status === "partial");
  const status = !f.enabled ? "disabled" : f.requires_key && !f.has_key ? "missing_key" : !last ? "never_run" : f.consecutive_failures > 0 ? "failing" : "ok";
  return { ...f, last_run_at: last?.started_at ?? null, last_success_at: lastSuccess?.finished_at ?? null, status, last_run: last };
}

// ---------- rules: schema + evaluation ----------
const ENUMS = { IocType: ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"], Tlp: ["clear", "green", "amber", "amber+strict", "red"], Env: ["prod", "staging", "dev", "corp"], AssetType: ["domain", "hostname", "ipv4", "ipv6", "cidr", "application", "brand"] };
const F = (name, type, label, e) => ({ name, type, label, ...(e ? { enum: e } : {}) });
const G = {
  IOC: [F("ioc.type", "enum", "Indicator type", ENUMS.IocType), F("ioc.value", "string", "Indicator value"), F("ioc.confidence", "number", "Confidence (0-100)"), F("ioc.sources", "string_list", "Reporting feeds"), F("ioc.tags", "string_list", "Tags"), F("ioc.threat_types", "string_list", "Threat types"), F("ioc.malware_families", "string_list", "Malware families"), F("ioc.tlp", "enum", "TLP", ENUMS.Tlp), F("ioc.attack_techniques", "string_list", "ATT&CK techniques")],
  VULN: [F("cve.id", "string", "CVE id"), F("cve.cvss", "number", "CVSS base score (0-10)"), F("cve.severity", "enum", "CVSS severity", ["none", "low", "medium", "high", "critical"]), F("cve.kev", "boolean", "Listed in CISA KEV"), F("cve.ransomware", "boolean", "Known ransomware campaign use (KEV)"), F("cve.vendor", "string_list", "Vendors"), F("cve.product", "string_list", "Products"), F("cve.cwe", "string_list", "CWE ids")],
  KEV: [F("cve.kev_name", "string", "KEV vulnerability name")],
  VULN_MATCH: [F("match.type", "enum", "Asset match type", ["cpe", "vendor_product", "manual"])],
  EXPOSURE: [F("breach.name", "string", "Breach name"), F("breach.data_classes", "string_list", "Compromised data classes"), F("breach.is_sensitive", "boolean", "Sensitive breach"), F("breach.is_verified", "boolean", "Verified breach"), F("breach.is_stealer_log", "boolean", "Stealer-log breach"), F("breach.added_days_ago", "number", "Days since the breach was added")],
  FEED: [F("feed.source_key", "string", "Feed source key"), F("feed.consecutive_failures", "number", "Consecutive failures"), F("feed.error", "string", "Last error")],
  ASSET: [F("asset.criticality", "number", "Asset criticality (1-5)"), F("asset.internet_facing", "boolean", "Internet-facing asset"), F("asset.environment", "enum", "Asset environment", ENUMS.Env), F("asset.type", "enum", "Asset type", ENUMS.AssetType), F("asset.tags", "string_list", "Asset tags")],
  RISK: [F("risk_score", "number", "Risk score (0-100)"), F("severity", "enum", "Severity", ["info", "low", "medium", "high", "critical"])],
};
export const RULE_SCHEMA = {
  event_types: [
    ["ioc.created", "New indicator ingested"], ["ioc.asset_match", "Indicator matches an organization asset"], ["vuln.created", "New vulnerability published"],
    ["vuln.kev_added", "Vulnerability added to the CISA KEV catalog"], ["vuln.asset_match", "Vulnerability affects an organization asset"],
    ["exposure.detected", "Credential exposure detected"], ["feed.failed", "Feed run failed"],
  ].map(([id, label]) => ({ id, label })),
  fields: {
    "ioc.created": [...G.IOC, ...G.RISK], "ioc.asset_match": [...G.IOC, ...G.ASSET, ...G.RISK], "vuln.created": [...G.VULN, ...G.RISK],
    "vuln.kev_added": [...G.VULN, ...G.KEV, ...G.RISK], "vuln.asset_match": [...G.VULN, ...G.VULN_MATCH, ...G.ASSET, ...G.RISK],
    "exposure.detected": [...G.EXPOSURE, ...G.ASSET, ...G.RISK], "feed.failed": [...G.FEED, ...G.RISK],
  },
  operators: { number: ["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "exists"], string: ["eq", "ne", "in", "not_in", "contains", "starts_with", "exists"], boolean: ["eq", "ne", "exists"], string_list: ["contains", "in", "not_in", "starts_with", "exists"], enum: ["eq", "ne", "in", "not_in", "exists"] },
};
const PAYLOAD_MAP = {
  "ioc.type": "type", "ioc.value": "value", "ioc.confidence": "confidence", "ioc.sources": "sources", "ioc.tags": "tags", "ioc.threat_types": "threat_types", "ioc.malware_families": "malware_families", "ioc.tlp": "tlp", "ioc.attack_techniques": "attack_techniques",
  "cve.id": "cve_id", "cve.cvss": "cvss_score", "cve.severity": "cvss_severity", "cve.kev": "kev", "cve.vendor": "vendors", "cve.product": "products", "cve.cwe": "cwe_ids", "cve.kev_name": "kev_name", "match.type": "match_type",
  "breach.name": "breach_name", "breach.data_classes": "data_classes", "breach.is_sensitive": "is_sensitive", "breach.is_verified": "is_verified", "breach.is_stealer_log": "is_stealer_log", "breach.added_days_ago": "breach_added_days_ago",
  "feed.source_key": "source_key", "feed.consecutive_failures": "consecutive_failures", "feed.error": "error",
};
function validateConditions(c, fields, path = "$", loc = ["body", "conditions"], depth = 1, errs = []) {
  const push = (msg, type) => errs.push({ loc, msg, type, path });
  if (depth > 5) { push("conditions nested too deeply", "max_depth"); return errs; }
  if (!c || typeof c !== "object" || Array.isArray(c)) { push("invalid condition", "invalid_shape"); return errs; }
  if (Object.keys(c).length === 0) { if (depth > 1) push("empty condition", "empty_condition"); return errs; }
  for (const g of ["all", "any"]) if (g in c) {
    if (!Array.isArray(c[g]) || c[g].length === 0) push("group must not be empty", "empty_group");
    else c[g].forEach((x, i) => validateConditions(x, fields, `${path}.${g}[${i}]`, [...loc, g, i], depth + 1, errs));
    return errs;
  }
  if ("not" in c) return validateConditions(c.not, fields, `${path}.not`, [...loc, "not"], depth + 1, errs);
  const f = fields.find((x) => x.name === c.field);
  if (!f) { push(`unknown field ${c.field}`, "unknown_field"); return errs; }
  if (!RULE_SCHEMA.operators[f.type].includes(c.op)) { push(`operator ${c.op} not allowed for ${f.type}`, "operator_not_allowed"); return errs; }
  if (["in", "not_in"].includes(c.op) && (!Array.isArray(c.value) || c.value.length === 0)) push("list must not be empty", "empty_list");
  if (f.type === "enum" && c.op !== "exists") for (const v of [].concat(c.value)) if (!f.enum.includes(v)) push(`invalid value ${v}`, "invalid_enum_value");
  return errs;
}
function evaluate(c, ctx, reasons) {
  if (!c || Object.keys(c).length === 0) return true;
  if (c.all) return c.all.map((x) => evaluate(x, ctx, reasons)).every(Boolean);
  if (c.any) return c.any.map((x) => evaluate(x, ctx, reasons)).some(Boolean);
  if ("not" in c) return !evaluate(c.not, ctx, reasons);
  const has = Object.prototype.hasOwnProperty.call(ctx, c.field) && ctx[c.field] !== null && ctx[c.field] !== undefined;
  const actual = ctx[c.field];
  const v = c.value;
  const lower = (x) => (typeof x === "string" ? x.toLowerCase() : x);
  let ok = false;
  if (c.op === "exists") ok = has === (v ?? true);
  else if (has) {
    const list = Array.isArray(actual);
    switch (c.op) {
      case "eq": ok = lower(actual) === lower(v); break;
      case "ne": ok = lower(actual) !== lower(v); break;
      case "gt": ok = actual > v; break;
      case "gte": ok = actual >= v; break;
      case "lt": ok = actual < v; break;
      case "lte": ok = actual <= v; break;
      case "in": ok = list ? actual.some((a) => v.map(lower).includes(lower(a))) : v.map(lower).includes(lower(actual)); break;
      case "not_in": ok = list ? !actual.some((a) => v.map(lower).includes(lower(a))) : !v.map(lower).includes(lower(actual)); break;
      case "contains": ok = list ? actual.map(lower).includes(lower(v)) : String(lower(actual)).includes(lower(v)); break;
      case "starts_with": ok = list ? actual.some((a) => String(lower(a)).startsWith(lower(v))) : String(lower(actual)).startsWith(lower(v)); break;
    }
  }
  reasons.push(`${c.field} ${c.op} ${JSON.stringify(v ?? true)}: ${ok ? "matched" : "not matched"} (actual: ${has ? JSON.stringify(actual) : "missing"})`);
  return ok;
}
function riskFor(eventType, p, asset) {
  const factor = asset ? 0.6 + 0.1 * asset.criticality : 0.9;
  if (eventType.startsWith("vuln.")) return Math.min(100, Math.round(Math.round((p.cvss_score ?? 5) * 10) * factor + (p.kev ? 15 : 0) + (p.kev_ransomware === "Known" || p.kev_ransomware === true ? 5 : 0)));
  if (eventType.startsWith("ioc.")) return Math.min(100, Math.round((p.confidence ?? 50) * (asset ? factor : 1) + ((p.threat_types ?? []).includes("botnet_cc") ? 10 : 0)));
  if (eventType === "exposure.detected") return Math.min(100, Math.round((p.is_stealer_log ? 85 : (p.data_classes ?? []).some((d) => /password/i.test(d)) ? 75 : 30) * factor));
  return 30;
}
const SEV_ORDER = ["info", "low", "medium", "high", "critical"];
function validateRuleBody(body, partialLoc = ["body"]) {
  ensureKeys(body, ["name", "description", "enabled", "event_type", "conditions", "severity_floor", "severity_override", "attack_techniques", "channel_ids", "dedup_window_seconds", "version"], partialLoc);
  if (typeof body.name !== "string" || !body.name.trim() || body.name.length > 200) v422([...partialLoc, "name"], "String should have at least 1 character", "string_too_short");
  const fields = RULE_SCHEMA.fields[body.event_type];
  if (!fields) v422([...partialLoc, "event_type"], "unknown event type", "unknown_event_type");
  const errs = validateConditions(body.conditions ?? {}, fields, "$", [...partialLoc, "conditions"]);
  for (const [i, t] of (body.attack_techniques ?? []).entries()) if (!DB.TECH_NAME[t]) errs.push({ loc: [...partialLoc, "attack_techniques", i], msg: `unknown technique ${t}`, type: "unknown_technique" });
  for (const [i, c] of (body.channel_ids ?? []).entries()) if (!DB.CHANNELS.some((x) => x.id === c)) errs.push({ loc: [...partialLoc, "channel_ids", i], msg: "unknown channel", type: "unknown_channel" });
  const d = body.dedup_window_seconds ?? 86400;
  if (!Number.isInteger(d) || d < 0 || d > 2592000) errs.push({ loc: [...partialLoc, "dedup_window_seconds"], msg: "Input should be between 0 and 2592000", type: "less_than_equal" });
  if (errs.length) fail(422, "validation_error", "Rule validation failed", errs);
}
const ruleFrom = (body, prev) => ({
  id: prev?.id ?? uuid(`rule-new-${Date.now()}-${Math.random()}`), name: body.name.trim(), description: body.description ?? null, enabled: body.enabled ?? true,
  event_type: body.event_type, conditions: body.conditions ?? {}, severity_floor: body.severity_floor ?? null, severity_override: body.severity_override ?? null,
  attack_techniques: body.attack_techniques ?? [], channel_ids: body.channel_ids ?? [], dedup_window_seconds: body.dedup_window_seconds ?? 86400,
  version: prev ? prev.version + 1 : 1, created_at: prev?.created_at ?? new Date().toISOString(), updated_at: new Date().toISOString(),
});

// ---------- channels ----------
function validateChannel(body, type) {
  const cfg = body.config ?? {};
  const bad = (msg) => fail(422, "validation_error", `invalid channel configuration: ${msg}`, [{ loc: ["body", "config"], msg, type: "value_error" }]);
  const https = (u) => typeof u === "string" && /^https:\/\/[^\s/?#]+[^\s]*$/.test(u);
  if (type === "slack") {
    if (Object.keys(cfg).length) bad("slack channels take no config");
    if (body.secret != null && !/^https:\/\/hooks\.slack\.com\/services\/[\w-]+\/[\w-]+\/[\w-]+$/.test(body.secret)) bad("secret must be a https://hooks.slack.com/services/... URL");
  } else if (type === "email") {
    if (!Array.isArray(cfg.recipients) || cfg.recipients.length < 1 || cfg.recipients.length > 20) bad("config.recipients: 1 to 20 addresses");
    if (cfg.recipients.some((r) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(r))) bad("config.recipients: invalid address");
    if (body.secret) bad("email channels do not take a secret");
  } else if (type === "webhook") {
    if (!https(cfg.url)) bad("config.url: must be an https URL");
    if (body.secret != null && body.secret.length < 16) bad("secret: HMAC key must be at least 16 characters");
  } else if (type === "syslog_cef") {
    if (!cfg.host || !Number.isInteger(cfg.port) || cfg.port < 1 || cfg.port > 65535 || !["tcp", "tls", "udp"].includes(cfg.protocol)) bad("config: host, port (1-65535) and protocol tcp|tls|udp are required");
    if (body.secret) bad("syslog channels do not take a secret");
  } else if (type === "splunk_hec") {
    if (!https(cfg.url)) bad("config.url: must be an https URL");
    if (body.secret != null && !/^[A-Za-z0-9-]{8,128}$/.test(body.secret)) bad("secret: invalid HEC token");
  } else if (type === "telegram") {
    // the real API also calls getMe/getChat/getChatMember here; the mock never contacts Telegram
    if (Object.keys(cfg).some((k) => !["chat_id", "regional_feed"].includes(k))) bad("config: only chat_id and regional_feed");
    if (!/^(@[A-Za-z][A-Za-z0-9_]{3,30}[A-Za-z0-9]|-100\d{5,16})$/.test(String(cfg.chat_id ?? ""))) bad("config.chat_id: a channel @username or -100... id");
    if (cfg.regional_feed !== undefined && typeof cfg.regional_feed !== "boolean") bad("config.regional_feed: boolean");
    if (body.secret != null && !/^\d{3,20}:[A-Za-z0-9_-]{20,100}$/.test(body.secret)) bad("the secret must be a Telegram bot token");
  } else v422(["body", "type"], "invalid channel type", "enum");
}

// ---------- SSE ----------
const sseClients = new Set();
function broadcast(type, data) {
  const frame = `event: ${type}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of sseClients) res.write(frame);
}
let tick = 0;
function streamTick() {
  tick++;
  const a = DB.makeAlert(1000 + tick, 0);
  DB.ALERTS.unshift(a);
  broadcast("alert.created", alertSummary(a));
  if (tick % 3 === 0) {
    const open = DB.ALERTS.find((x, i) => i > 3 && x.status === "new");
    if (open) {
      open.status = "acknowledged";
      open.occurrences += 1;
      open.last_seen_at = new Date().toISOString();
      broadcast("alert.updated", alertSummary(open));
    }
  }
  if (tick % 4 === 0) broadcast("feed.run_finished", { source_key: "urlhaus", status: "success", created: 12 + tick, updated: 40 });
  if (tick % 7 === 0) broadcast("exposure.detected", { id: DB.EXPOSURES[tick % DB.EXPOSURES.length].id, severity: "high" });
}

// ---------- body ----------
async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 1024 * 1024) fail(413, "payload_too_large", "Request body too large");
    chunks.push(c);
  }
  if (!chunks.length) return undefined;
  if (!(req.headers["content-type"] ?? "").includes("application/json")) fail(415, "unsupported_media_type", "JSON bodies only");
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    fail(422, "validation_error", "Request validation failed", [{ loc: ["body"], msg: "JSON decode error", type: "json_invalid" }]);
  }
}

// ---------- routes ----------
const routes = [];
const route = (method, pattern, perm, handler) => {
  const keys = [];
  const re = new RegExp("^" + pattern.replace(/\{(\w+)\}/g, (_m, k) => (keys.push(k), "([^/]+)")) + "$");
  routes.push({ method, re, keys, perm, handler });
};
const V = "/api/v1";
const find = (list, key, val, what) => list.find((x) => x[key] === val) ?? notFound(what);
const sortCreatedDesc = (l, k = "created_at") => [...l].sort(byDesc(k));

// auth & health
route("GET", "/api/auth/me", "auth", () => ME());
route("POST", "/api/auth/logout", "auth", () => { S.loggedIn = false; audit("auth.logout", "session", null); return { logout_url: null }; });
route("GET", "/api/auth/login", "public", (_p, q) => { S.loggedIn = true; S.sessionStart = Date.now(); const rt = /^\/(?![/\\])[\x21-\x7e]*$/.test(q.return_to ?? "") ? q.return_to : "/"; return { __redirect: rt }; });
route("GET", "/api/auth/callback", "public", () => ({ __redirect: "/" }));
route("GET", "/api/health/live", "public", () => ({ status: "ok" }));
route("GET", "/api/health/ready", "public", () => ({ status: "ok", checks: { database: "ok", redis: "ok" } }));

// assets
route("GET", `${V}/assets`, "assets:read", (_p, q) => {
  let l = sortCreatedDesc(DB.ASSETS);
  if (q.type) l = l.filter((a) => a.type === q.type);
  if (q.verified !== undefined) l = l.filter((a) => a.verified === bool(q.verified));
  if (q.q) l = l.filter((a) => (a.value + " " + (a.display_name ?? "")).toLowerCase().includes(q.q.toLowerCase()));
  return paginate(l, q);
});
route("POST", `${V}/assets`, "assets:write", (_p, _q, b) => {
  ensureKeys(b, ["type", "value", "display_name", "owner_team", "criticality", "environment", "internet_facing", "tags", "monitor_hibp", "monitor_asm", "monitor_brand"]);
  if (!["domain", "hostname", "ipv4", "ipv6", "cidr", "application", "brand"].includes(b.type)) v422(["body", "type"], "invalid asset type", "enum");
  const value = requireStr(b, "value", 1, 300).toLowerCase();
  if (b.monitor_hibp || b.monitor_asm || b.monitor_brand) fail(422, "verification_required", "Monitoring can only be enabled on verified assets");
  if (DB.ASSETS.some((a) => a.type === b.type && a.value === value)) fail(409, "duplicate", "An asset with this type and value already exists");
  const now = new Date().toISOString();
  const a = { id: uuid(`asset-new-${now}-${value}`), type: b.type, value, display_name: b.display_name ?? null, owner_team: b.owner_team ?? null, criticality: b.criticality ?? 3, environment: b.environment ?? "prod", internet_facing: !!b.internet_facing, tags: b.tags ?? [], verified: false, verified_at: null, verification_method: null, monitor_hibp: false, monitor_asm: false, monitor_brand: false, software: [], created_at: now, updated_at: now };
  DB.ASSETS.push(a);
  audit("asset.create", "asset", a.id, { type: a.type });
  return [201, a];
});
route("GET", `${V}/assets/{id}`, "assets:read", (p) => find(DB.ASSETS, "id", p.id, "Asset"));
route("PATCH", `${V}/assets/{id}`, "assets:write", (p, _q, b) => {
  const a = find(DB.ASSETS, "id", p.id, "Asset");
  ensureKeys(b, ["display_name", "owner_team", "criticality", "environment", "internet_facing", "tags", "monitor_hibp", "monitor_asm", "monitor_brand"]);
  const next = { ...a, ...b };
  const net = ["domain", "hostname", "ipv4", "ipv6", "cidr"].includes(a.type);
  if ((next.monitor_hibp && !(a.type === "domain" && a.verified)) || (next.monitor_asm && !(net && a.verified)) || (next.monitor_brand && !(["domain", "brand"].includes(a.type) && a.verified))) fail(422, "verification_required", "Monitoring requires a verified asset of a suitable type");
  Object.assign(a, b, { updated_at: new Date().toISOString() });
  audit("asset.update", "asset", a.id, { fields: Object.keys(b) });
  return a;
});
route("DELETE", `${V}/assets/{id}`, "assets:write", (p) => {
  const a = find(DB.ASSETS, "id", p.id, "Asset");
  if (DB.EXPOSURES.some((e) => e.asset.id === a.id)) fail(409, "conflict", "The request conflicts with existing data");
  DB.ASSETS.splice(DB.ASSETS.indexOf(a), 1);
  audit("asset.delete", "asset", a.id);
  return [204];
});
route("POST", `${V}/assets/{id}/verify`, "assets:write", (p, _q, b) => {
  const a = find(DB.ASSETS, "id", p.id, "Asset");
  ensureKeys(b, ["method", "evidence"]);
  if (!["dns_txt", "hibp_verified", "ipam_import", "registrar_record", "manual_approval"].includes(b.method)) v422(["body", "method"], "invalid method", "enum");
  Object.assign(a, { verified: true, verified_at: new Date().toISOString(), verification_method: b.method, updated_at: new Date().toISOString() });
  audit("asset.verify", "asset", a.id, { method: b.method });
  return a;
});
route("POST", `${V}/assets/{id}/unverify`, "assets:write", (p) => {
  const a = find(DB.ASSETS, "id", p.id, "Asset");
  Object.assign(a, { verified: false, verified_at: null, verification_method: null, monitor_hibp: false, monitor_asm: false, monitor_brand: false, updated_at: new Date().toISOString() });
  audit("asset.unverify", "asset", a.id);
  return a;
});
route("POST", `${V}/assets/{id}/software`, "assets:write", (p, _q, b) => {
  const a = find(DB.ASSETS, "id", p.id, "Asset");
  ensureKeys(b, ["vendor", "product", "version", "cpe23"]);
  const vendor = requireStr(b, "vendor", 1, 100).toLowerCase().replace(/[^a-z0-9._-]/g, "");
  const product = requireStr(b, "product", 1, 100).toLowerCase().replace(/[^a-z0-9._-]/g, "");
  const version = b.version ?? "*";
  if (a.software.some((s) => s.vendor === vendor && s.product === product && s.version === version)) fail(409, "conflict", "The request conflicts with existing data");
  const s = { id: uuid(`sw-new-${Date.now()}-${product}`), vendor, product, version, cpe23: b.cpe23 ?? null };
  a.software.push(s);
  audit("asset.software_add", "asset", a.id, { vendor, product });
  return [201, s];
});
route("DELETE", `${V}/assets/{id}/software/{sid}`, "assets:write", (p) => {
  const a = find(DB.ASSETS, "id", p.id, "Asset");
  const s = find(a.software, "id", p.sid, "Software");
  a.software.splice(a.software.indexOf(s), 1);
  return [204];
});

// integrations & governance
route("GET", `${V}/integrations`, "integrations:read", () => [...DB.INTEGRATIONS].sort((a, b) => a.name.localeCompare(b.name)));
route("PUT", `${V}/integrations/{name}`, "integrations:write", (p, _q, b) => {
  ensureKeys(b, ["kind", "config", "secret", "clear_secret", "enabled"]);
  if (!/^[a-z0-9][a-z0-9_-]{1,62}$/.test(p.name)) v422(["path", "name"], "invalid name", "string_pattern_mismatch");
  if (b.config && Object.keys(b.config).some((k) => /(password|passwd|secret|token|api[_-]?key|auth[_-]?key|private[_-]?key|credential)/i.test(k))) v422(["body", "config"], "config must not contain secrets; use the secret field", "value_error");
  let it = DB.INTEGRATIONS.find((x) => x.name === p.name);
  const now = new Date().toISOString();
  if (it && it.kind !== b.kind) fail(409, "kind_mismatch", "The integration exists with a different kind");
  if (!it) { it = { id: uuid(`int-${p.name}-${now}`), kind: b.kind, name: p.name, config: {}, enabled: true, has_secret: false, secret_fingerprint: null, secret_updated_at: null, created_at: now, updated_at: now }; DB.INTEGRATIONS.push(it); }
  if (b.config != null) it.config = b.config;
  if (b.enabled != null) it.enabled = b.enabled;
  if (b.secret) Object.assign(it, { has_secret: true, secret_fingerprint: createHash("sha256").update(b.secret).digest("hex").slice(0, 8), secret_updated_at: now });
  else if (b.clear_secret) Object.assign(it, { has_secret: false, secret_fingerprint: null, secret_updated_at: now });
  it.updated_at = now;
  audit("integration.update", "integration", it.name, { secret_changed: !!b.secret || !!b.clear_secret });
  return it;
});
route("DELETE", `${V}/integrations/{name}`, "integrations:write", (p) => { const it = find(DB.INTEGRATIONS, "name", p.name, "Integration"); DB.INTEGRATIONS.splice(DB.INTEGRATIONS.indexOf(it), 1); return [204]; });
route("GET", `${V}/audit/verify`, "audit:verify", () => {
  let prev = "0".repeat(64);
  for (const r of DB.AUDIT) {
    const { hash, prev_hash, ...row } = r;
    if (prev_hash !== prev || createHash("sha256").update(prev + JSON.stringify(row)).digest("hex") !== hash) return { ok: false, checked: r.id, first_broken_id: r.id, head_id: r.id, head_hash: hash, reason: "hash mismatch" };
    prev = hash;
  }
  const head = DB.AUDIT[DB.AUDIT.length - 1];
  return { ok: true, checked: DB.AUDIT.length, first_broken_id: null, head_id: head.id, head_hash: head.hash, reason: null };
});
route("GET", `${V}/audit`, "audit:read", (_p, q) => {
  let l = [...DB.AUDIT].reverse();
  for (const k of ["action", "actor_id", "target_type", "target_id", "outcome"]) if (q[k]) l = l.filter((r) => r[k] === q[k]);
  if (q.since) l = l.filter((r) => r.ts >= new Date(q.since).toISOString());
  if (q.until) l = l.filter((r) => r.ts < new Date(q.until).toISOString());
  return paginate(l, q);
});
route("GET", `${V}/privacy/processing-records`, "privacy:read", (_p, q) => {
  let l = sortCreatedDesc(DB.PROCESSING, "started_at");
  for (const k of ["check_type", "lawful_basis", "outcome"]) if (q[k]) l = l.filter((r) => r[k] === q[k]);
  return paginate(l, q);
});
route("GET", `${V}/privacy/retention`, "privacy:read", () => DB.RETENTION);
route("PUT", `${V}/privacy/retention/{dc}`, "retention:write", (p, _q, b) => {
  const r = DB.RETENTION.find((x) => x.data_class === p.dc) ?? fail(404, "not_found", "Unknown data class");
  ensureKeys(b, ["retention_days", "legal_hold", "action"]);
  if (!Number.isInteger(b.retention_days) || b.retention_days < 1 || b.retention_days > 3650) v422(["body", "retention_days"], "Input should be between 1 and 3650", "less_than_equal");
  Object.assign(r, { retention_days: b.retention_days, ...(b.legal_hold != null ? { legal_hold: b.legal_hold } : {}), ...(b.action != null ? { action: b.action } : {}), updated_at: new Date().toISOString(), updated_by: ME().user.id });
  audit("retention.update", "retention", p.dc, { retention_days: b.retention_days });
  return r;
});
route("GET", `${V}/users`, "users:read", () => DB.USERS);

// IOCs
function iocFilter(q) {
  let l = [...DB.IOCS].sort(byDesc("last_seen"));
  if (q.q) l = l.filter((i) => i.value.toLowerCase().includes(q.q.toLowerCase()));
  for (const k of ["type", "status"]) if (q[k]) l = l.filter((i) => i[k] === q[k]);
  if (q.source) l = l.filter((i) => i.sources.includes(q.source));
  if (q.min_confidence) l = l.filter((i) => i.confidence >= Number(q.min_confidence));
  if (q.tag) l = l.filter((i) => i.tags.includes(q.tag.toLowerCase()));
  if (q.technique) l = l.filter((i) => i.attack_techniques.includes(q.technique));
  if (q.malware) l = l.filter((i) => i.malware_families.some((m) => m.toLowerCase() === q.malware.toLowerCase()));
  if (q.seen_after) l = l.filter((i) => i.last_seen >= new Date(q.seen_after).toISOString());
  if (q.seen_before) l = l.filter((i) => i.last_seen < new Date(q.seen_before).toISOString());
  return l;
}
route("GET", `${V}/iocs/stats`, "iocs:read", () => {
  const active = DB.IOCS.filter((i) => i.status === "active");
  const by_type = {}, by_source = {};
  for (const i of active) { by_type[i.type] = (by_type[i.type] ?? 0) + 1; for (const s of i.sources) by_source[s] = (by_source[s] ?? 0) + 1; }
  return { active: active.length, new_24h: DB.IOCS.filter((i) => i.created_at >= iso(D)).length, by_type, by_source };
});
route("GET", `${V}/iocs/export`, "iocs:export", (_p, q) => {
  if (!["stix", "csv"].includes(q.format)) v422(["query", "format"], "Input should be 'stix' or 'csv'", "enum");
  const l = iocFilter(q).slice(0, 50000);
  const stamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15) + "Z";
  audit("iocs.export", "ioc", null, { format: q.format, rows: l.length });
  if (q.format === "stix") return { __file: JSON.stringify({ type: "bundle", id: `bundle--${uuid(stamp)}`, objects: l.map(DB.stixFor) }, null, 2), type: "application/stix+json;version=2.1", name: `sentinel-iocs-${stamp}.json`, headers: { "X-Export-Rows": String(l.length), "X-Export-Truncated": "false" } };
  const cell = (v) => { let s = Array.isArray(v) ? v.join(";") : String(v ?? ""); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  const cols = ["id", "type", "value", "status", "confidence", "tlp", "first_seen", "last_seen", "expires_at", "sources", "source_count", "tags", "threat_types", "malware_families", "attack_techniques"];
  return { __file: [cols.join(","), ...l.map((i) => cols.map((c) => cell(i[c])).join(","))].join("\r\n") + "\r\n", type: "text/csv; charset=utf-8", name: `sentinel-iocs-${stamp}.csv`, headers: { "X-Export-Rows": String(l.length), "X-Export-Truncated": "false" } };
});
route("GET", `${V}/iocs`, "iocs:read", (_p, q) => paginate(iocFilter(q).map((i) => pickKeys(i, IOC_SUMMARY_KEYS)), q));
route("GET", `${V}/iocs/{id}`, "iocs:read", (p) => iocDetail(find(DB.IOCS, "id", p.id, "IOC")));
route("POST", `${V}/iocs/{id}/tags`, "iocs:write", (p, _q, b) => {
  const i = find(DB.IOCS, "id", p.id, "IOC");
  ensureKeys(b, ["add", "remove"]);
  const norm = (t, idx, k) => { const s = String(t).trim().toLowerCase(); if (!/^[a-z0-9:._-]{1,64}$/.test(s)) v422(["body", k, idx], "invalid tag", "invalid_tag"); return s; };
  const add = (b.add ?? []).map((t, k) => norm(t, k, "add"));
  const rm = (b.remove ?? []).map((t, k) => norm(t, k, "remove"));
  const tags = Array.from(new Set([...i.tags.filter((t) => !rm.includes(t)), ...add]));
  if (tags.length > 50) fail(422, "too_many_tags", "An indicator can carry at most 50 tags");
  i.tags = tags;
  audit("ioc.tags", "ioc", i.id, { add, remove: rm });
  return iocDetail(i);
});
route("PATCH", `${V}/iocs/{id}`, "iocs:write", (p, _q, b) => {
  const i = find(DB.IOCS, "id", p.id, "IOC");
  ensureKeys(b, ["status"]);
  if (!["false_positive", "active"].includes(b.status)) v422(["body", "status"], "Input should be 'false_positive' or 'active'", "enum");
  if (b.status === "active" && i.status === "allowlisted") fail(409, "allowlisted", "The indicator matches the allowlist");
  if (b.status === "active" && i.status === "expired") fail(409, "expired", "The indicator has expired");
  if (b.status !== i.status) { i.status = b.status === "active" && i.expires_at < new Date().toISOString() ? "expired" : b.status; audit("ioc.status", "ioc", i.id, { status: i.status }); }
  return iocDetail(i);
});
route("GET", `${V}/allowlist`, "iocs:read", () => sortCreatedDesc(DB.ALLOWLIST));
route("POST", `${V}/allowlist`, "allowlist:write", (_p, _q, b) => {
  ensureKeys(b, ["type", "value", "reason", "expires_at"]);
  const value = requireStr(b, "value", 1, 2048);
  requireStr(b, "reason", 3, 500);
  if (b.type === "cidr" && Number(value.split("/")[1]) < 8) fail(422, "invalid_value", "CIDR is broader than /8");
  if (b.expires_at && b.expires_at <= new Date().toISOString()) fail(422, "invalid_value", "expires_at must be in the future");
  if (DB.ALLOWLIST.some((x) => x.type === b.type && x.value === value)) fail(409, "duplicate", "This allowlist entry already exists");
  const e = { id: uuid(`al-${Date.now()}-${value}`), type: b.type, value, reason: b.reason.trim(), created_by: ME().user.id, expires_at: b.expires_at ?? null, created_at: new Date().toISOString() };
  DB.ALLOWLIST.push(e);
  for (const i of DB.IOCS) if (i.value === value || (b.type === "domain_suffix" && i.value.endsWith(value))) i.status = "allowlisted";
  audit("allowlist.add", "allowlist", e.id, { type: e.type });
  return [201, e];
});
route("DELETE", `${V}/allowlist/{id}`, "allowlist:write", (p) => { const e = find(DB.ALLOWLIST, "id", p.id, "Allowlist entry"); DB.ALLOWLIST.splice(DB.ALLOWLIST.indexOf(e), 1); audit("allowlist.delete", "allowlist", e.id); return [204]; });

// vulnerabilities, feeds, attack
route("GET", `${V}/vulnerabilities/stats`, "vulns:read", () => {
  const open = DB.MATCHES.filter((m) => m.status === "open");
  return { kev_total: DB.VULNS.filter((v) => v.kev).length, kev_added_7d: DB.VULNS.filter((v) => v.kev && v.kev_date_added >= DB.day(7)).length, open_matches: open.length, critical_open_matches: open.filter((m) => (DB.VULNS.find((v) => v.cve_id === m.cve_id)?.cvss_score ?? 0) >= 9).length };
});
route("GET", `${V}/vulnerabilities`, "vulns:read", (_p, q, _b, raw) => {
  let l = [...DB.VULNS].sort(byDesc("last_modified"));
  if (q.q) l = l.filter((v) => (v.cve_id + " " + v.description).toLowerCase().includes(q.q.toLowerCase()));
  if (q.kev !== undefined) l = l.filter((v) => v.kev === bool(q.kev));
  if (q.min_cvss) l = l.filter((v) => (v.cvss_score ?? -1) >= Number(q.min_cvss));
  const sev = raw.getAll("severity");
  if (sev.length) l = l.filter((v) => sev.includes(v.cvss_severity));
  if (q.matched !== undefined) l = l.filter((v) => (openMatches(v.cve_id) > 0) === bool(q.matched));
  if (q.added_after) l = l.filter((v) => v.kev_date_added && v.kev_date_added >= q.added_after);
  return paginate(l.map(vulnSummary), q);
});
route("GET", `${V}/vulnerabilities/{cve}`, "vulns:read", (p) => {
  const v = find(DB.VULNS, "cve_id", p.cve.toUpperCase(), "Vulnerability");
  return { ...strip(v), open_matches: openMatches(v.cve_id), matches: DB.MATCHES.filter((m) => m.cve_id === v.cve_id).sort((a, b) => b.criticality - a.criticality).map(matchOut) };
});
route("PATCH", `${V}/vulnerabilities/{cve}/matches/{mid}`, "vulns:write", (p, _q, b) => {
  const m = DB.MATCHES.find((x) => x.id === p.mid && x.cve_id === p.cve.toUpperCase()) ?? notFound("Match");
  ensureKeys(b, ["status"]);
  if (!["open", "mitigated", "accepted_risk", "false_positive"].includes(b.status)) v422(["body", "status"], "invalid status", "enum");
  m.status = b.status;
  audit("vuln.match_status", "vuln_match", m.id, { status: b.status });
  return matchOut(m);
});
route("GET", `${V}/feeds`, "feeds:read", (_p, q) => (q.module === "regional" ? [] : DB.FEEDS.map(feedOut)));
route("PATCH", `${V}/feeds/{key}`, "feeds:configure", (p, _q, b) => {
  const f = find(DB.FEEDS, "key", p.key, "Feed");
  ensureKeys(b, ["enabled", "interval_seconds", "reliability", "default_confidence", "default_tlp"]);
  if (b.interval_seconds != null && (b.interval_seconds < 60 || b.interval_seconds > 604800)) v422(["body", "interval_seconds"], "Input should be between 60 and 604800", "greater_than_equal");
  for (const [k, v] of Object.entries(b)) if (v != null) f[k] = v;
  audit("feed.configure", "feed", f.key, b);
  return feedOut(f);
});
route("POST", `${V}/feeds/{key}/run`, "feeds:run", (p) => {
  const f = find(DB.FEEDS, "key", p.key, "Feed");
  if (!f.enabled || (f.requires_key && !f.has_key)) fail(409, "conflict", "The feed is disabled or missing its API key");
  const run = { id: uuid(`run-${f.key}-${Date.now()}`), trigger: "manual", status: "running", started_at: new Date().toISOString(), finished_at: null, fetched: 0, created: 0, updated: 0, rejected: 0, allowlisted: 0, error: null };
  DB.FEED_RUNS[f.key].unshift(run);
  setTimeout(() => { Object.assign(run, { status: "success", finished_at: new Date().toISOString(), fetched: 120, created: 14, updated: 96 }); f.consecutive_failures = 0; broadcast("feed.run_finished", { source_key: f.key, status: "success", created: 14, updated: 96 }); }, 3000);
  audit("feed.run", "feed", f.key);
  return [202, { queued: true }];
});
route("GET", `${V}/feeds/{key}/runs`, "feeds:read", (p, q) => { find(DB.FEEDS, "key", p.key, "Feed"); return DB.FEED_RUNS[p.key].slice(0, Number(q.limit ?? 50)); });
// regional threat feed (Module 8): registry, candidates, dictionary, masked items, incidents, LLM status, settings
const LEGAL_REF = /^[A-Za-z0-9][A-Za-z0-9 ._:/#()-]*$/;
const SOURCE_KEY = /^[a-z0-9][a-z0-9_]{0,47}$/;
const COUNTRIES5 = ["UZ", "KZ", "KG", "TJ", "TM"];
const CONNECTORS = ["rss", "html", "gdelt", "ransomwarelive", "telegram_web", "telegram_mtproto", "onion"];
const TELEGRAM = ["telegram_web", "telegram_mtproto"];
// publication policy locked to "never" (backend LOCKED_POLICY_REASONS)
const LOCKED_POLICY = { ransomwarelive: "until the legal review of the provider's terms is done", onion: "leak-site listings read over Tor are never published" };
const lockedPolicy = (connector, requested) => {
  if (!(connector in LOCKED_POLICY)) return null;
  if (requested != null && requested !== "never") fail(409, "publication_policy_locked", `The publication policy of ${connector} sources is locked to 'never' (${LOCKED_POLICY[connector]})`);
  return "never";
};
const requireLegalRef = (b, key = "legal_ref") => {
  const v = typeof b[key] === "string" ? b[key].trim() : "";
  if (v.length < 2 || v.length > 64 || !LEGAL_REF.test(v)) v422(["body", key], "String should match the legal reference pattern", "string_pattern_mismatch");
  return v;
};
const checkConfig = (connector, config) => {
  if (config === null || typeof config !== "object" || Array.isArray(config)) fail(422, "invalid_config", "config must be an object");
  if (Object.keys(config).some((k) => /(password|secret|token|api[_-]?key|credential|authorization|cookie|session|header)/i.test(k))) fail(422, "invalid_config", "config keys must not hold secrets; use the write-only secret field");
  if (["rss", "html"].includes(connector) && !/^https:\/\/[^/@\s]+/.test(config.url ?? "")) fail(422, "invalid_config", "url: url must use https");
  if (connector === "telegram_web" && !/^[A-Za-z0-9_]{5,32}$/.test(config.username ?? "")) fail(422, "invalid_config", "username: invalid format");
  if (connector === "telegram_mtproto") {
    if (config.invite_link !== undefined && !config.invite_approval_ref) fail(422, "invalid_config", "config: invite_link needs invite_approval_ref (the owner's recorded approval for this channel)");
    if (config.invite_link === undefined && !/^[A-Za-z0-9_]{5,32}$/.test(config.username ?? "")) fail(422, "invalid_config", "username: invalid format");
  }
  if (connector === "onion" && !/^http:\/\/[a-z2-7]{56}\.onion\/?$/.test(config.base_url ?? "")) fail(422, "invalid_config", "base_url: invalid format");
  return config;
};
const regionalSource = (key) => DB.REGIONAL_SOURCES.find((x) => x.key === key) ?? notFound("Regional source");
function createRegionalSource(b, extra = {}) {
  if (!SOURCE_KEY.test(b.key ?? "")) v422(["body", "key"], "String should match pattern", "string_pattern_mismatch");
  if (DB.REGIONAL_SOURCES.some((x) => x.key === b.key) || DB.FEEDS.some((x) => x.key === b.key)) fail(409, "conflict", "A feed source with this key already exists");
  if (!CONNECTORS.includes(b.connector)) v422(["body", "connector"], "Input should be a regional connector", "enum");
  const legal_ref = requireLegalRef(b);
  const reliability = b.reliability ?? "C";
  const telegram = TELEGRAM.includes(b.connector);
  const onion = b.connector === "onion";
  if (telegram && b.source_type !== "telegram_channel") fail(422, "validation_error", "Telegram sources must use source_type 'telegram_channel'");
  const config = checkConfig(b.connector, b.config ?? {});
  if (onion && b.source_type !== "onion_site") fail(422, "validation_error", "Onion sources must use source_type 'onion_site'");
  const locked = lockedPolicy(b.connector, b.publication_policy);
  const family = telegram && b.config?.username ? `telegram:${b.config.username.toLowerCase()}` : onion && b.config?.group ? `leaksite:${b.config.group.toLowerCase()}` : b.key;
  const source = {
    key: b.key, name: b.name, connector: b.connector, connector_available: telegram || onion, enabled: false, status: "disabled", reliability,
    interval_seconds: b.interval_seconds ?? 3600, config, lawful_basis: "legitimate_interests",
    purpose: onion ? "Network and information security: regional threat intelligence from published leak-site listings" : "Network and information security: regional threat intelligence from published sources",
    lia_ref: b.lia_ref ?? "LIA-SENTINEL-001",
    last_run_at: null, last_success_at: null, consecutive_failures: 0, last_run: null, warnings: [],
    profile: {
      source_type: b.source_type, country_focus: b.country_focus ?? [], language: b.language ?? null,
      publication_policy: locked ?? b.publication_policy ?? (telegram ? "review" : DB.REGIONAL_SETTINGS.publication_policy_by_reliability[reliability]), legal_ref,
      approved_by: ME().user.id, approved_at: new Date().toISOString(), source_family: family, attribution: null, notes: b.notes ?? null,
    },
    ...extra,
  };
  DB.REGIONAL_SOURCES.push(source);
  audit("regional.source.create", "feed_source", source.key, { connector: source.connector, legal_ref });
  return source;
}
// connection: what the latest run says about reaching the source (the backend derives it from feed_runs)
function withConnection(s) {
  const [connection, connection_error] = !s.enabled
    ? ["paused", null]
    : !s.last_run_at
      ? ["unknown", null]
      : s.consecutive_failures > 0
        ? ["offline", s.last_error ?? "ConnectError: the source did not answer"]
        : ["online", null];
  return { ...s, connection, connection_error };
}
route("GET", `${V}/regional/sources`, "regional:read", () => [...DB.REGIONAL_SOURCES].sort((a, b) => a.name.localeCompare(b.name)).map(withConnection));
route("POST", `${V}/regional/sources`, "regional:configure", (_p, _q, b) => {
  ensureKeys(b, ["key", "name", "connector", "config", "reliability", "source_type", "legal_ref", "country_focus", "language", "publication_policy", "interval_seconds", "lia_ref", "source_family", "attribution", "notes"]);
  requireStr(b, "name", 1, 200);
  return [201, withConnection(createRegionalSource(b))];
});
route("PATCH", `${V}/regional/sources/{key}`, "regional:configure", (p, _q, b) => {
  const src = regionalSource(p.key);
  ensureKeys(b, ["name", "config", "reliability", "source_type", "legal_ref", "country_focus", "language", "publication_policy", "interval_seconds", "lia_ref", "source_family", "attribution", "notes"]);
  if (b.config !== undefined) src.config = checkConfig(src.connector, b.config);
  if (b.publication_policy !== undefined) lockedPolicy(src.connector, b.publication_policy);
  if (src.connector === "onion" && b.source_type !== undefined && b.source_type !== "onion_site") fail(422, "validation_error", "Onion sources must use source_type 'onion_site'");
  for (const k of ["name", "reliability", "interval_seconds", "lia_ref"]) if (b[k] != null) src[k] = b[k];
  for (const k of ["source_type", "legal_ref", "country_focus", "language", "publication_policy", "source_family", "attribution", "notes"]) if (b[k] !== undefined) src.profile[k] = b[k];
  audit("regional.source.update", "feed_source", src.key, { fields: Object.keys(b) });
  return withConnection(src);
});
for (const action of ["enable", "disable"]) {
  route("POST", `${V}/regional/sources/{key}/${action}`, "regional:configure", (p) => {
    const src = regionalSource(p.key);
    if (action === "enable" && !src.connector_available) fail(409, "connector_unavailable", "This source's connector is not available in this release");
    if (action === "enable" && src.connector === "telegram_mtproto" && !(DB.TELEGRAM_STATUS.api_credentials_present && DB.TELEGRAM_STATUS.session_present)) {
      fail(409, "telegram_not_logged_in", "Store the Telegram API credentials (make load-secrets) and log in (make telegram-login) first");
    }
    if (action === "enable" && src.connector === "onion" && !(src.config.item_selector && (src.config.victim_selector || src.config.title_selector))) {
      fail(409, "config_incomplete", "item_selector, victim_selector or title_selector: required before this source can be enabled");
    }
    // stage 6: a soft warning (enabling still proceeds) while an enabled ransomware.live source may cover the site
    const aggregators = DB.REGIONAL_SOURCES.filter((x) => x.connector === "ransomwarelive" && x.enabled).map((x) => x.key);
    const warnings = action === "enable" && src.connector === "onion" && aggregators.length
      ? [`An enabled ransomware.live source (${aggregators.join(", ")}) may already cover this leak site. Do not read a site over Tor that the aggregator already covers.`]
      : [];
    src.enabled = action === "enable";
    src.status = src.enabled ? "never_run" : "disabled";
    audit(`regional.source.${action}`, "feed_source", src.key, warnings.length ? { warnings } : undefined);
    return { ...withConnection(src), warnings };
  });
}
route("DELETE", `${V}/regional/sources/{key}`, "regional:configure", (p) => {
  const src = regionalSource(p.key);
  DB.REGIONAL_SOURCES.splice(DB.REGIONAL_SOURCES.indexOf(src), 1);
  // the candidate it was approved from goes back to "proposed"
  for (const c of DB.REGIONAL_CANDIDATES.filter((x) => x.source_key === src.key)) Object.assign(c, { status: "proposed", source_key: null, decided_by: null, decided_at: null, decision_note: null });
  audit("regional.source.delete", "feed_source", src.key, { connector: src.connector });
  return [204];
});
route("GET", `${V}/regional/candidates`, "regional:read", (_p, q) => {
  if (q.status && !["proposed", "approved", "rejected"].includes(q.status)) v422(["query", "status"], "Input should be 'proposed', 'approved' or 'rejected'", "enum");
  return DB.REGIONAL_CANDIDATES.filter((c) => !q.status || c.status === q.status);
});
route("POST", `${V}/regional/candidates/{id}/approve`, "regional:configure", (p, _q, b) => {
  const c = find(DB.REGIONAL_CANDIDATES, "id", p.id, "Candidate");
  ensureKeys(b, ["legal_ref", "reliability", "publication_policy", "key", "name", "config", "interval_seconds", "lia_ref"]);
  if (c.status !== "proposed") fail(409, "conflict", `This candidate was already ${c.status}`);
  const config = b.config ?? (["rss", "html"].includes(c.connector) ? { url: c.url } : c.connector === "gdelt" ? { query: "(cyberattack OR ransomware)", countries: ["UZ", "KZ", "KG", "TI", "TX"] } : { countries: c.country_focus.length ? c.country_focus : COUNTRIES5 });
  const src = createRegionalSource({ key: b.key ?? c.key, name: b.name ?? c.name, connector: c.connector, config, reliability: b.reliability ?? c.suggested_reliability, source_type: c.source_type, legal_ref: b.legal_ref, country_focus: c.country_focus, language: c.language, publication_policy: b.publication_policy ?? null });
  Object.assign(c, { status: "approved", source_key: src.key, decided_by: ME().user.id, decided_at: new Date().toISOString() });
  audit("regional.candidate.approve", "regional_candidate", c.id, { source_key: src.key });
  return c;
});
route("POST", `${V}/regional/candidates/{id}/reject`, "regional:configure", (p, _q, b) => {
  const c = find(DB.REGIONAL_CANDIDATES, "id", p.id, "Candidate");
  ensureKeys(b, ["note"]);
  const note = requireStr(b, "note", 1, 500);
  if (c.status !== "proposed") fail(409, "conflict", `This candidate was already ${c.status}`);
  Object.assign(c, { status: "rejected", decision_note: note, decided_by: ME().user.id, decided_at: new Date().toISOString() });
  audit("regional.candidate.reject", "regional_candidate", c.id, { note });
  return c;
});
route("GET", `${V}/regional/dictionary`, "regional:read", (_p, q) => {
  const s = (q.q ?? "").toLowerCase();
  let l = [...DB.REGIONAL_TERMS].sort((a, b) => (a.kind + a.normalized).localeCompare(b.kind + b.normalized));
  if (q.kind) l = l.filter((t) => t.kind === q.kind);
  if (q.country) l = l.filter((t) => t.country === q.country);
  if (q.enabled !== undefined) l = l.filter((t) => t.enabled === bool(q.enabled));
  if (s) l = l.filter((t) => [t.value, t.normalized, ...t.aliases].some((v) => v.toLowerCase().includes(s)));
  return paginate(l, q);
});
const TERM_KEYS = ["kind", "value", "country", "lang", "script", "weight", "sector", "aliases", "enabled", "source_ref"];
route("POST", `${V}/regional/dictionary`, "regional:dictionary", (_p, _q, b) => {
  ensureKeys(b, TERM_KEYS);
  const value = requireStr(b, "value", 1, 200);
  if (["actor", "campaign"].includes(b.kind) && !b.source_ref) v422(["body"], "actor and campaign terms need a source_ref (the published report that names them)");
  const normalized = value.toLowerCase();
  if (DB.REGIONAL_TERMS.some((t) => t.kind === b.kind && t.normalized === normalized && t.country === (b.country ?? null))) fail(409, "conflict", "This term already exists for that kind and country");
  const now = new Date().toISOString();
  const t = { id: uuid(`regional-term-${Date.now()}-${value}`), kind: b.kind, value, normalized, country: b.country ?? null, lang: b.lang ?? null, script: /[Ѐ-ӿ]/.test(value) ? "cyrl" : "latn", weight: b.weight ?? 50, sector: b.sector ?? null, aliases: b.aliases ?? [], enabled: b.enabled ?? true, source_ref: b.source_ref ?? null, created_by: ME().user.id, created_at: now, updated_at: now, seeded: false };
  DB.REGIONAL_TERMS.push(t);
  audit("regional.dictionary.create", "regional_dictionary_term", t.id, { kind: t.kind, value });
  return [201, t];
});
route("PATCH", `${V}/regional/dictionary/{id}`, "regional:dictionary", (p, _q, b) => {
  const t = find(DB.REGIONAL_TERMS, "id", p.id, "Dictionary term");
  ensureKeys(b, TERM_KEYS.filter((k) => k !== "kind"));
  for (const [k, v] of Object.entries(b)) t[k] = v;
  if (b.value) t.normalized = b.value.toLowerCase();
  t.updated_at = new Date().toISOString();
  audit("regional.dictionary.update", "regional_dictionary_term", t.id, { fields: Object.keys(b) });
  return t;
});
route("DELETE", `${V}/regional/dictionary/{id}`, "regional:dictionary", (p) => {
  const t = find(DB.REGIONAL_TERMS, "id", p.id, "Dictionary term");
  if (t.seeded) fail(409, "seeded_term", "Seeded terms come back on the next seed run; disable this term instead");
  DB.REGIONAL_TERMS.splice(DB.REGIONAL_TERMS.indexOf(t), 1);
  audit("regional.dictionary.delete", "regional_dictionary_term", t.id);
  return [204];
});
route("POST", `${V}/regional/dictionary/test`, "regional:read", (_p, _q, b) => {
  ensureKeys(b, ["text"]);
  const text = requireStr(b, "text", 1, 5000);
  const lower = text.toLowerCase();
  const matches = [];
  for (const t of DB.REGIONAL_TERMS.filter((x) => x.enabled)) {
    for (const form of [t.value, ...t.aliases]) {
      const at = lower.indexOf(form.toLowerCase());
      if (at >= 0) {
        matches.push({ kind: t.kind, term_id: t.id, value: t.value, country: t.country, weight: t.weight, span: [at, at + form.length], matched: text.slice(at, at + form.length) });
        break;
      }
    }
  }
  const scores = {};
  for (const m of matches) scores[m.country ?? "*"] = Math.min(100, (scores[m.country ?? "*"] ?? 0) + m.weight);
  const threshold = DB.REGIONAL_SETTINGS.thresholds.region_min_score;
  return { matches, scores, threshold, relevant: Object.values(scores).some((v) => v >= threshold) };
});
const ITEM_STATUSES = ["new", "relevant", "needs_review", "published", "rejected"];
route("GET", `${V}/regional/items`, "regional:read", (_p, q) => {
  if (q.country && !COUNTRIES5.includes(q.country)) v422(["query", "country"], "Input should be one of UZ, KZ, KG, TJ, TM", "enum");
  if (q.status && !ITEM_STATUSES.includes(q.status)) v422(["query", "status"], `Input should be one of ${ITEM_STATUSES.join(", ")}`, "literal_error");
  let l = sortCreatedDesc(DB.REGIONAL_ITEMS, "fetched_at");
  if (q.status) l = l.filter((i) => i.status === q.status);
  if (q.source) l = l.filter((i) => i.source_key === q.source);
  if (q.country) l = l.filter((i) => i.countries.includes(q.country));
  if (q.since) l = l.filter((i) => i.fetched_at >= q.since);
  const page = paginate(l, q);
  return { items: page.items.map(itemOut), next_cursor: page.next_cursor };
});
// stage 5: analysed images of an item; the image itself is never served. The OCR text of an image that showed
// personal data goes to regional:review only.
const mediaOf = (itemId) => (DB.REGIONAL_MEDIA[itemId] ?? []).map((m) => ({ ...m, ocr_text: m.contains_personal_data && !can("regional:review") ? null : m.ocr_text }));
const itemOut = (it) => ({ ...it, media_count: (DB.REGIONAL_MEDIA[it.id] ?? []).length });
route("GET", `${V}/regional/items/{id}`, "regional:read", (p) => {
  const it = find(DB.REGIONAL_ITEMS, "id", p.id, "Item");
  return { ...itemOut(it), media: mediaOf(it.id) };
});
// incidents: the analyst feed (clustered items with structured facts and a review state)
const CATEGORIES = ["ransomware", "data_leak", "phishing_fraud", "ddos_hacktivism", "defacement", "apt_espionage", "malware_campaign", "vulnerability", "access_sale", "other"];
const SEVERITIES5 = ["info", "low", "medium", "high", "critical"];
const REVIEW_STATUSES = ["unreviewed", "relevant", "irrelevant"];
const INCIDENT_KEYS = ["id", "title", "category", "severity", "countries", "sectors", "actors", "cves", "is_claim", "global_critical", "confidence", "source_count", "independent_source_count", "review_status", "victim_disclosure", "summary_uz", "summary_source", "first_seen_at", "last_seen_at"];
const INCIDENT_ITEM_KEYS = ["id", "source_key", "title", "snippet", "canonical_url", "language", "published_at", "fetched_at", "status", "countries", "category", "severity", "is_claim", "classifier", "contains_personal_data", "connector", "has_media"];
// telegram/onion: at least one report of the incident comes from a Telegram connector / an onion listing
const incidentOut = (i) => ({
  ...pickKeys(i, INCIDENT_KEYS),
  telegram: DB.REGIONAL_ITEMS.some((it) => it.incident_id === i.id && TELEGRAM.includes(it.connector)),
  onion: DB.REGIONAL_ITEMS.some((it) => it.incident_id === i.id && it.connector === "onion"),
});
const enumQuery = (q, key, values) => {
  if (q[key] !== undefined && !values.includes(q[key])) v422(["query", key], `Input should be one of ${values.join(", ")}`, "literal_error");
};
const isoQuery = (q, key) => {
  if (q[key] !== undefined && Number.isNaN(Date.parse(q[key]))) v422(["query", key], "Input should be a valid datetime", "datetime_from_date_parsing");
  return q[key] === undefined ? undefined : new Date(q[key]).toISOString();
};
function incidentDetail(i) {
  const items = DB.REGIONAL_ITEMS.filter((it) => it.incident_id === i.id).sort((a, b) => (a.fetched_at < b.fetched_at ? -1 : a.fetched_at > b.fetched_at ? 1 : 0));
  const sources = [...new Set(items.map((it) => it.source_key))].sort().flatMap((key) => {
    const s = DB.REGIONAL_SOURCES.find((x) => x.key === key);
    return s ? [{ key: s.key, name: s.name, connector: s.connector, reliability: s.reliability, source_type: s.profile?.source_type ?? null, source_family: s.profile?.source_family ?? null, publication_policy: s.profile?.publication_policy ?? null }] : [];
  });
  const cve_links = i.cves.map((c) => {
    const v = DB.VULNS.find((x) => x.cve_id === c);
    return { cve_id: c, known: !!v, kev: !!v?.kev };
  });
  // the claimed victim (already masked) is shown with regional:review, or to everyone when the victim was named publicly
  const showVictim = i.victim_disclosure === "named" || can("regional:review");
  return {
    ...incidentOut(i), iocs: i.iocs, mentions: i.mentions, confidence_breakdown: i.confidence_breakdown, cve_links,
    claimed_victim: showVictim ? i.claimed_victim : null, review_note: i.review_note, reviewed_by: i.reviewed_by, reviewed_at: i.reviewed_at,
    items: items.map((it) => ({ ...pickKeys(it, INCIDENT_ITEM_KEYS), media: mediaOf(it.id) })), sources,
  };
}
// Stage 7 overview: counts per window as the incident feed shows them (irrelevant hidden), and the switches.
const countBy = (keys, values) => {
  const out = Object.fromEntries(keys.map((k) => [k, 0]));
  for (const v of values) out[v] = (out[v] ?? 0) + 1;
  return out;
};
route("GET", `${V}/regional/overview`, "regional:read", () => {
  const now = Date.now();
  const windows = [7, 30].map((days) => {
    const since = new Date(now - days * 864e5).toISOString();
    const l = DB.REGIONAL_INCIDENTS.filter((i) => i.review_status !== "irrelevant" && new Date(i.last_seen_at).toISOString() >= since);
    return {
      days, since, total: l.length, without_country: l.filter((i) => i.countries.length === 0).length,
      by_country: countBy(COUNTRIES5, l.flatMap((i) => i.countries)), by_category: countBy(CATEGORIES, l.map((i) => i.category)),
      by_severity: countBy(SEVERITIES5, l.map((i) => i.severity)),
    };
  });
  const enabled = (connectors) => DB.REGIONAL_SOURCES.filter((s) => s.enabled && connectors.includes(s.connector)).length;
  const s = DB.REGIONAL_SETTINGS;
  return {
    generated_at: new Date(now).toISOString(), windows,
    pipeline: {
      llm_enabled: !!s.llm.enabled, media_enabled: !!s.media?.enabled, vision_enabled: !!s.media?.vision_enabled, publishing_enabled: !!s.publishing.enabled,
      telegram_sources_enabled: enabled(["telegram_web", "telegram_mtproto"]), onion_sources_enabled: enabled(["onion"]),
    },
  };
});
route("GET", `${V}/regional/incidents`, "regional:read", (_p, q) => {
  enumQuery(q, "country", COUNTRIES5);
  enumQuery(q, "category", CATEGORIES);
  enumQuery(q, "severity", SEVERITIES5);
  enumQuery(q, "review_status", REVIEW_STATUSES);
  enumQuery(q, "global_critical", ["true", "false"]);
  if (q.source !== undefined && !SOURCE_KEY.test(q.source)) v422(["query", "source"], "String should match pattern", "string_pattern_mismatch");
  if (q.q !== undefined && (q.q.length < 1 || q.q.length > 200)) v422(["query", "q"], "String should have between 1 and 200 characters", "string_too_long");
  const since = isoQuery(q, "since");
  const until = isoQuery(q, "until");
  let l = [...DB.REGIONAL_INCIDENTS].sort(byDesc("last_seen_at"));
  l = q.review_status ? l.filter((i) => i.review_status === q.review_status) : l.filter((i) => i.review_status !== "irrelevant");
  if (q.country) l = l.filter((i) => i.countries.includes(q.country));
  if (q.category) l = l.filter((i) => i.category === q.category);
  if (q.severity) l = l.filter((i) => i.severity === q.severity);
  if (q.global_critical) l = l.filter((i) => i.global_critical === (q.global_critical === "true"));
  if (since) l = l.filter((i) => new Date(i.last_seen_at).toISOString() >= since);
  if (until) l = l.filter((i) => new Date(i.last_seen_at).toISOString() < until);
  if (q.q) l = l.filter((i) => i.title.toLowerCase().includes(q.q.toLowerCase()));
  if (q.source) l = l.filter((i) => DB.REGIONAL_ITEMS.some((it) => it.incident_id === i.id && it.source_key === q.source));
  const page = paginate(l, q);
  return { items: page.items.map(incidentOut), next_cursor: page.next_cursor };
});
route("GET", `${V}/regional/incidents/{id}`, "regional:read", (p) => incidentDetail(find(DB.REGIONAL_INCIDENTS, "id", p.id, "Incident")));
route("POST", `${V}/regional/incidents/{id}/review`, "regional:review", (p, _q, b) => {
  ensureKeys(b, ["action", "note"]);
  if (!["relevant", "irrelevant"].includes(b.action)) v422(["body", "action"], "Input should be 'relevant' or 'irrelevant'", "literal_error");
  const note = b.note == null ? null : requireStr(b, "note", 1, 500);
  const i = find(DB.REGIONAL_INCIDENTS, "id", p.id, "Incident");
  const from = i.review_status;
  Object.assign(i, { review_status: b.action, review_note: note, reviewed_by: ME().user.id, reviewed_at: new Date().toISOString() });
  // nothing is deleted: irrelevant rejects the incident's pending items, relevant confirms those waiting for review
  const pending = b.action === "irrelevant" ? ["needs_review", "relevant"] : ["needs_review"];
  let updated = 0;
  for (const it of DB.REGIONAL_ITEMS) {
    if (it.incident_id === i.id && pending.includes(it.status)) {
      it.status = b.action === "irrelevant" ? "rejected" : "relevant";
      updated += 1;
    }
  }
  audit("regional.incident.review", "regional_incident", i.id, { from, to: b.action, note, items_updated: updated });
  return incidentDetail(i);
});
// ---------- publication (stage 3) ----------
// decision as the backend computes it, simplified: ransomware.live/onion never; Telegram, claims and weak sources review
function publishDecision(i) {
  const connectors = DB.REGIONAL_ITEMS.filter((it) => it.incident_id === i.id).map((it) => it.connector);
  if (connectors.some((c) => c === "ransomwarelive" || c === "onion")) return "never";
  if (!connectors.length || connectors.some((c) => TELEGRAM.includes(c)) || i.is_claim) return "review";
  return i.independent_source_count >= 2 || i.confidence >= 0.75 ? "auto" : "auto_labeled";
}
const SEV_UZ = { critical: "Kritik", high: "Yuqori", medium: "O'rta", low: "Past", info: "Axborot" };
const previewOf = (i) =>
  `${SEV_UZ[i.severity] ?? i.severity}: ${i.category}\n${i.countries.join(", ") || "mintaqa"}\n\n${i.summary_uz ?? ""}\n\nIshonchlilik: ${Math.round(i.confidence * 100)}% · Manbalar: ${i.source_count}\n${[...i.countries.map((c) => `#${c}`), `#${i.category}`].join(" ")}`;
const publishOut = (i) => {
  const decision = publishDecision(i);
  const enabled = DB.REGIONAL_SETTINGS.publishing.enabled;
  const approved = i.publish_review === "approved" && decision !== "never";
  const feed = DB.CHANNELS.some((c) => c.type === "telegram" && c.enabled && c.config.regional_feed === true);
  const scheduled = !approved ? "none" : !enabled || !feed ? "held" : ["high", "critical"].includes(i.severity) ? "post" : "digest";
  return { incident_id: i.id, publish_decision: decision, publish_review: i.publish_review ?? null, victim_disclosure: i.victim_disclosure, summary_uz: i.summary_uz, summary_source: i.summary_source, publishing_enabled: enabled, scheduled };
};
route("GET", `${V}/regional/review`, "regional:review", (_p, q) => {
  const l = [...DB.REGIONAL_INCIDENTS]
    .sort(byDesc("last_seen_at"))
    .filter((i) => i.review_status !== "irrelevant" && !i.publish_review && publishDecision(i) === "review");
  const page = paginate(l, q);
  return {
    items: page.items.map((i) => ({
      ...incidentOut(i), publish_decision: "review", publish_review: null, pending_kind: "post", claimed_victim: i.claimed_victim,
      victim_may_be_named: i.independent_source_count >= 2, preview: previewOf(i),
    })),
    next_cursor: page.next_cursor,
  };
});
const publishNote = (b) => (b.note == null ? null : requireStr(b, "note", 1, 500));
route("POST", `${V}/regional/incidents/{id}/publish`, "regional:review", (p, _q, b) => {
  ensureKeys(b, ["note", "victim_disclosure"]);
  const i = find(DB.REGIONAL_INCIDENTS, "id", p.id, "Incident");
  const note = publishNote(b);
  if (b.victim_disclosure != null && !["named", "sector_only"].includes(b.victim_disclosure)) v422(["body", "victim_disclosure"], "Input should be 'named' or 'sector_only'", "literal_error");
  if (publishDecision(i) === "never") fail(409, "publication_never", "This incident can never be published (source policy 'never')");
  Object.assign(i, { publish_review: "approved", ...(b.victim_disclosure ? { victim_disclosure: b.victim_disclosure } : {}) });
  audit("regional.incident.publish_approve", "regional_incident", i.id, { note, victim_disclosure: i.victim_disclosure });
  return publishOut(i);
});
route("POST", `${V}/regional/incidents/{id}/reject`, "regional:review", (p, _q, b) => {
  ensureKeys(b, ["note"]);
  const i = find(DB.REGIONAL_INCIDENTS, "id", p.id, "Incident");
  const note = publishNote(b);
  i.publish_review = "rejected";
  audit("regional.incident.publish_reject", "regional_incident", i.id, { note });
  return publishOut(i);
});
route("POST", `${V}/regional/incidents/{id}/edit-summary`, "regional:review", (p, _q, b) => {
  ensureKeys(b, ["summary_uz"]);
  const i = find(DB.REGIONAL_INCIDENTS, "id", p.id, "Incident");
  const text = requireStr(b, "summary_uz", 10, 1200);
  Object.assign(i, { summary_uz: text.replace(/[^@\s]+@[^@\s]+\.[^@\s]+/g, "[EMAIL]"), summary_source: "analyst" });
  audit("regional.incident.edit_summary", "regional_incident", i.id, { length: i.summary_uz.length });
  return publishOut(i);
});
route("GET", `${V}/regional/publications`, "regional:read", (_p, q) => {
  enumQuery(q, "status", ["pending", "sent", "retrying", "failed", "dead"]);
  enumQuery(q, "kind", ["post", "update", "digest"]);
  let l = [...DB.REGIONAL_PUBLICATIONS].sort(byDesc("created_at"));
  if (q.status) l = l.filter((x) => x.status === q.status);
  if (q.kind) l = l.filter((x) => x.kind === q.kind);
  return paginate(l, q);
});
route("PUT", `${V}/regional/settings/publishing`, "regional:configure", (_p, _q, b) => {
  ensureKeys(b, ["enabled", "auto_llm_summary"]);
  if (typeof b.enabled !== "boolean") v422(["body", "enabled"], "Input should be a valid boolean", "bool_type");
  if (b.auto_llm_summary != null && typeof b.auto_llm_summary !== "boolean") v422(["body", "auto_llm_summary"], "Input should be a valid boolean", "bool_type");
  const cur = DB.REGIONAL_SETTINGS.publishing;
  const llm = b.auto_llm_summary ?? cur.auto_llm_summary;
  const changed = [b.enabled !== cur.enabled ? "enabled" : null, llm !== cur.auto_llm_summary ? "auto_llm_summary" : null].filter(Boolean);
  if (changed.length) {
    // enabled_at moves only when publishing is switched on
    DB.REGIONAL_SETTINGS.publishing = { enabled: b.enabled, enabled_at: b.enabled && !cur.enabled ? new Date().toISOString() : cur.enabled_at, auto_llm_summary: llm };
    audit("regional.settings.publishing", "regional_settings", "1", { enabled: b.enabled, auto_llm_summary: llm, changed });
  }
  return DB.REGIONAL_SETTINGS;
});
route("PUT", `${V}/regional/settings/media`, "regional:configure", (_p, _q, b) => {
  ensureKeys(b, ["enabled", "vision_enabled"]);
  for (const k of ["enabled", "vision_enabled"]) if (typeof b[k] !== "boolean") v422(["body", k], "Input should be a valid boolean", "bool_type");
  const cur = DB.REGIONAL_SETTINGS.media;
  const changed = ["enabled", "vision_enabled"].filter((k) => b[k] !== cur[k]);
  if (changed.length) {
    DB.REGIONAL_SETTINGS.media = { enabled: b.enabled, vision_enabled: b.vision_enabled };
    audit("regional.settings.media", "regional_settings", "1", { enabled: b.enabled, vision_enabled: b.vision_enabled, changed });
  }
  return DB.REGIONAL_SETTINGS;
});
route("GET", `${V}/regional/telegram/status`, "regional:configure", () => {
  const enabled = (c) => DB.REGIONAL_SOURCES.filter((x) => x.enabled && x.connector === c).length;
  return { ...DB.TELEGRAM_STATUS, web_sources_enabled: enabled("telegram_web"), mtproto_sources_enabled: enabled("telegram_mtproto") };
});
route("GET", `${V}/regional/llm/status`, "regional:configure", () => {
  const llm = DB.REGIONAL_SETTINGS.llm;
  const model = llm.model ?? DB.REGIONAL_LLM_DEFAULT_MODEL;
  const model_present = DB.REGIONAL_LLM_MODELS.includes(model);
  return {
    enabled: llm.enabled, provider: llm.provider, model, configured: true, reachable: true, model_present, version: "0.0.0-example",
    error: model_present ? null : "model_missing", today: { ...DB.REGIONAL_LLM_USAGE }, max_daily_calls: llm.max_daily_calls,
    cap_reached: DB.REGIONAL_LLM_USAGE.calls >= llm.max_daily_calls, telegram_content_allowed: llm.telegram_content_allowed,
  };
});
const MODEL_NAME = /^[A-Za-z0-9][A-Za-z0-9._:/-]*$/;
const intIn = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi;
function settingsThresholds(t) {
  ensureKeys(t, ["immediate_min_severity", "region_min_score", "region_borderline_score"], ["body", "thresholds"]);
  if (!SEVERITIES5.includes(t.immediate_min_severity)) v422(["body", "thresholds", "immediate_min_severity"], `Input should be one of ${SEVERITIES5.join(", ")}`, "literal_error");
  if (!intIn(t.region_min_score, 1, 100)) v422(["body", "thresholds", "region_min_score"], "Input should be between 1 and 100", "less_than_equal");
  let borderline = t.region_borderline_score;
  if (borderline == null) borderline = Math.max(1, Math.floor(t.region_min_score / 2));
  else if (!intIn(borderline, 1, 100)) v422(["body", "thresholds", "region_borderline_score"], "Input should be between 1 and 100", "less_than_equal");
  else if (borderline > t.region_min_score) v422(["body", "thresholds"], "Value error, region_borderline_score must not exceed region_min_score");
  return { immediate_min_severity: t.immediate_min_severity, region_min_score: t.region_min_score, region_borderline_score: borderline };
}
function settingsLlm(l) {
  ensureKeys(l, ["enabled", "telegram_content_allowed", "daily_budget_usd", "provider", "model", "max_daily_calls"], ["body", "llm"]);
  const provider = l.provider ?? "ollama";
  if (provider !== "ollama") v422(["body", "llm", "provider"], "Input should be 'ollama'", "literal_error");
  let model = null;
  if (l.model != null) {
    model = typeof l.model === "string" ? l.model.trim() : "";
    if (model.length < 1 || model.length > 100 || !MODEL_NAME.test(model)) v422(["body", "llm", "model"], "String should match pattern", "string_pattern_mismatch");
  }
  const max_daily_calls = l.max_daily_calls ?? 500;
  if (!intIn(max_daily_calls, 1, 20000)) v422(["body", "llm", "max_daily_calls"], "Input should be between 1 and 20000", "less_than_equal");
  const budget = Number(l.daily_budget_usd ?? 0);
  if (!(budget >= 0 && budget <= 10000)) v422(["body", "llm", "daily_budget_usd"], "Input should be between 0 and 10000", "less_than_equal");
  return { enabled: !!l.enabled, telegram_content_allowed: !!l.telegram_content_allowed, daily_budget_usd: budget, provider, model, max_daily_calls };
}
route("GET", `${V}/regional/settings`, "regional:read", () => DB.REGIONAL_SETTINGS);
route("PUT", `${V}/regional/settings`, "regional:configure", (_p, _q, b) => {
  ensureKeys(b, ["publication_policy_by_reliability", "thresholds", "digest", "global_critical_enabled", "llm", "legal_ref"]);
  const thresholds = settingsThresholds(b.thresholds);
  const llmIn = settingsLlm(b.llm);
  const was = DB.REGIONAL_SETTINGS.llm.telegram_content_allowed;
  const allowed = llmIn.telegram_content_allowed;
  if (allowed && !was && !b.legal_ref) fail(422, "legal_ref_required", "Allowing Telegram content to reach an LLM needs the legal reference that approves it (legal_ref)");
  const llm = { ...llmIn, telegram_legal_ref: allowed ? (b.legal_ref ? requireLegalRef(b) : DB.REGIONAL_SETTINGS.llm.telegram_legal_ref) : null };
  Object.assign(DB.REGIONAL_SETTINGS, { publication_policy_by_reliability: b.publication_policy_by_reliability, thresholds, digest: b.digest, global_critical_enabled: !!b.global_critical_enabled, llm, updated_by: ME().user.id, updated_at: new Date().toISOString() });
  audit("regional.settings.update", "regional_settings", "1", { fields: Object.keys(b) });
  if (allowed !== was) audit("regional.settings.telegram_content_allowed", "regional_settings", "1", { allowed, legal_ref: llm.telegram_legal_ref });
  return DB.REGIONAL_SETTINGS;
});
route("GET", `${V}/attack/techniques`, "attack:read", (_p, q) => {
  const s = (q.q ?? "").toLowerCase();
  return DB.TECHNIQUES.filter((t) => !s || t.id.toLowerCase().startsWith(s) || t.name.toLowerCase().includes(s)).slice(0, Number(q.limit ?? 50));
});

// exposures
const EXPOSURE_FLOW = { new: ["triaged", "false_positive"], triaged: ["reset_requested", "accepted_risk", "false_positive"], reset_requested: ["reset_completed", "triaged"], reset_completed: ["closed"], accepted_risk: ["triaged", "closed"], false_positive: ["triaged"], closed: [] };
const OPEN_EXP = ["new", "triaged", "reset_requested"];
route("GET", `${V}/exposures/stats`, "exposures:read", () => {
  const by_status = Object.fromEntries(Object.keys(EXPOSURE_FLOW).map((s) => [s, 0]));
  const by_severity = Object.fromEntries(DB.SEVERITIES.map((s) => [s, 0]));
  const top = {};
  for (const e of DB.EXPOSURES) {
    by_status[e.status]++;
    if (OPEN_EXP.includes(e.status)) by_severity[e.severity]++;
    const b = breachFor(e.breach_name);
    top[b.name] = top[b.name] ?? { name: b.name, title: b.title, count: 0 };
    top[b.name].count++;
  }
  return { open: DB.EXPOSURES.filter((e) => OPEN_EXP.includes(e.status)).length, new_7d: DB.EXPOSURES.filter((e) => e.first_detected_at >= iso(7 * D)).length, by_status, by_severity, top_breaches: Object.values(top).sort((a, b) => b.count - a.count).slice(0, 10) };
});
route("GET", `${V}/exposures/domains`, "exposures:read", () =>
  DB.ASSETS.filter((a) => a.type === "domain" && a.verified && a.monitor_hibp).map((a) => {
    const rec = DB.PROCESSING.find((r) => r.check_type === "hibp_domain_search" && r.subject_ref === a.id);
    return { asset_id: a.id, domain: a.value, verified: true, monitor_hibp: true, last_checked_at: rec?.finished_at ?? null, last_outcome: rec?.outcome ?? null, open_exposures: DB.EXPOSURES.filter((e) => e.asset.id === a.id && OPEN_EXP.includes(e.status)).length };
  }),
);
route("POST", `${V}/exposures/check`, "exposures:check", (_p, _q, b) => {
  ensureKeys(b, ["asset_id", "lawful_basis", "purpose", "lia_ref", "consent_ref"]);
  if (!["consent", "contract", "legal_obligation", "vital_interests", "public_task", "legitimate_interests"].includes(b.lawful_basis)) v422(["body", "lawful_basis"], "invalid lawful basis", "enum");
  requireStr(b, "purpose", 10, 500);
  if (b.lawful_basis === "legitimate_interests" && !b.lia_ref) v422(["body"], "lia_ref is required for legitimate_interests", "value_error");
  if (b.lawful_basis === "consent" && !b.consent_ref) v422(["body"], "consent_ref is required for consent", "value_error");
  const a = find(DB.ASSETS, "id", b.asset_id, "Asset");
  if (!(a.type === "domain" && a.verified && a.monitor_hibp)) fail(422, "not_monitorable", "Only verified domains with HIBP monitoring can be checked");
  const now = new Date().toISOString();
  const rec = { id: uuid(`pr-${now}`), check_type: "hibp_domain_search", subject_type: "asset", subject_ref: a.id, lawful_basis: b.lawful_basis, purpose: b.purpose, lia_ref: b.lia_ref ?? null, consent_ref: b.consent_ref ?? null, performed_by: ME().user.id, performed_by_system: null, started_at: now, finished_at: now, outcome: "success", result_summary: { breached_accounts: 3, new_exposures: 0 }, retention_until: new Date(Date.now() + 1095 * D).toISOString() };
  DB.PROCESSING.unshift(rec);
  audit("exposure.check", "asset", a.id, { lawful_basis: b.lawful_basis });
  return [202, { queued: true, processing_record_id: rec.id }];
});
function doReset(e, provider, note) {
  if (e.status !== "triaged") throw new HttpError(409, "invalid_transition", `An exposure cannot move from ${e.status} to reset_requested`);
  const now = new Date().toISOString();
  Object.assign(e, { status: "reset_requested", reset_provider: provider, reset_ref: provider === "manual" ? null : `${provider === "keycloak" ? "kc" : "wh"}-${randomBytes(4).toString("hex")}`, reset_requested_at: now, closed_at: null });
  const row = audit("exposure.reset_requested", "exposure", e.id, { from: "triaged", to: "reset_requested", note: note ?? null, email_masked: e.email_masked, provider, reset_ref: e.reset_ref });
  e.timeline.push(row);
}
route("POST", `${V}/exposures/bulk-reset`, "exposures:reset_bulk", (_p, _q, b) => {
  ensureKeys(b, ["ids", "provider", "reason"]);
  if (!Array.isArray(b.ids) || b.ids.length < 1 || b.ids.length > 100) v422(["body", "ids"], "1 to 100 ids", "too_short");
  if (!["keycloak", "webhook", "manual"].includes(b.provider)) v422(["body", "provider"], "invalid provider", "enum");
  requireStr(b, "reason", 3, 1000);
  const requested = [], failed = [];
  for (const id of b.ids) {
    const e = DB.EXPOSURES.find((x) => x.id === id);
    if (!e) { failed.push({ id, error: "not_found" }); continue; }
    try { doReset(e, b.provider, b.reason); requested.push(id); } catch { failed.push({ id, error: "invalid_transition" }); }
  }
  return { requested, failed };
});
route("GET", `${V}/exposures`, "exposures:read", (_p, q) => {
  let l = sortCreatedDesc(DB.EXPOSURES, "first_detected_at");
  if (q.status) l = l.filter((e) => e.status === q.status);
  if (q.severity) l = l.filter((e) => e.severity === q.severity);
  if (q.asset_id) l = l.filter((e) => e.asset.id === q.asset_id);
  if (q.breach) l = l.filter((e) => breachFor(e.breach_name).name === q.breach);
  return paginate(l.map(exposureOut), q);
});
route("GET", `${V}/exposures/{id}`, "exposures:read", (p) => {
  const e = find(DB.EXPOSURES, "id", p.id, "Exposure");
  const created = { ts: e.first_detected_at, action: "exposure.detected", actor_display: "hibp ingest", outcome: "success", details: { breach: breachFor(e.breach_name).name, email_masked: e.email_masked } };
  return { ...exposureOut(e), score_breakdown: e.score_breakdown, timeline: [created, ...e.timeline.map((r) => pickKeys(r, ["ts", "action", "actor_display", "outcome", "details"]))] };
});
route("POST", `${V}/exposures/{id}/transition`, "exposures:workflow", (p, _q, b) => {
  const e = find(DB.EXPOSURES, "id", p.id, "Exposure");
  ensureKeys(b, ["to", "note", "accepted_until"]);
  if (b.to === "reset_requested") fail(409, "use_reset", "Use POST /exposures/{id}/reset to request a reset");
  if (!(EXPOSURE_FLOW[e.status] ?? []).includes(b.to)) fail(409, "invalid_transition", `An exposure cannot move from ${e.status} to ${b.to}`);
  if (e.status === "false_positive" && S.role !== "admin") fail(403, "forbidden", "You do not have permission to perform this action");
  if (b.to === "accepted_risk") {
    if (!can("exposures:accept_risk")) fail(403, "forbidden", "You do not have permission to perform this action");
    const t = Date.parse(b.accepted_until ?? "");
    if (!b.accepted_until || !/(Z|[+-]\d\d:\d\d)$/.test(b.accepted_until) || !(t > Date.now() && t <= Date.now() + 365 * D)) v422(["body", "accepted_until"], "accepted_until must be a timezone-aware time within the next 365 days", "value_error");
  }
  const from = e.status;
  Object.assign(e, { status: b.to, accepted_until: b.to === "accepted_risk" ? b.accepted_until : null, closed_at: ["closed", "false_positive"].includes(b.to) ? new Date().toISOString() : null, ...(b.to === "reset_completed" ? { reset_completed_at: new Date().toISOString() } : {}) });
  e.timeline.push(audit("exposure.transition", "exposure", e.id, { from, to: b.to, note: b.note ?? null, email_masked: e.email_masked, ...(b.accepted_until ? { accepted_until: b.accepted_until } : {}) }));
  return exposureOut(e);
});
route("POST", `${V}/exposures/{id}/reset`, "exposures:reset", (p, _q, b) => {
  const e = find(DB.EXPOSURES, "id", p.id, "Exposure");
  ensureKeys(b, ["provider", "note"]);
  if (!["keycloak", "webhook", "manual"].includes(b.provider)) v422(["body", "provider"], "invalid provider", "enum");
  doReset(e, b.provider, b.note);
  return exposureOut(e);
});
route("POST", `${V}/exposures/{id}/reset/complete`, "exposures:workflow", (p, _q, b) => {
  const e = find(DB.EXPOSURES, "id", p.id, "Exposure");
  if (b) ensureKeys(b, ["note"]);
  if (e.status !== "reset_requested") fail(409, "invalid_transition", `An exposure cannot move from ${e.status} to reset_completed`);
  Object.assign(e, { status: "reset_completed", reset_completed_at: new Date().toISOString() });
  e.timeline.push(audit("exposure.transition", "exposure", e.id, { from: "reset_requested", to: "reset_completed", note: b?.note ?? null, email_masked: e.email_masked }));
  return exposureOut(e);
});
route("GET", `${V}/breaches`, "exposures:read", (_p, q) => {
  const s = (q.q ?? "").toLowerCase();
  return DB.BREACHES.filter((b) => (!b.is_sensitive || can("exposures:read_sensitive")) && (!s || `${b.name} ${b.title} ${b.domain}`.toLowerCase().includes(s))).slice(0, Number(q.limit ?? 50));
});

// alerts
const ALERT_FLOW = { new: ["acknowledged", "in_progress", "resolved", "false_positive", "suppressed"], acknowledged: ["in_progress", "resolved", "false_positive", "suppressed"], in_progress: ["resolved", "false_positive", "suppressed"], resolved: ["new"], false_positive: ["new"], suppressed: ["new"] };
const OPEN_ALERT = ["new", "acknowledged", "in_progress"];
const alertDetail = (a) => strip(a);
route("GET", `${V}/alerts/stats`, "alerts:read", () => {
  const open_by_severity = Object.fromEntries(DB.SEVERITIES.map((s) => [s, 0]));
  const by_status = Object.fromEntries(Object.keys(ALERT_FLOW).map((s) => [s, 0]));
  const tech = {};
  for (const a of DB.ALERTS) {
    by_status[a.status]++;
    if (OPEN_ALERT.includes(a.status)) open_by_severity[a.severity]++;
    for (const t of a.attack_techniques) tech[t] = (tech[t] ?? 0) + 1;
  }
  return { open_by_severity, new_24h: DB.ALERTS.filter((a) => a.created_at >= iso(D)).length, by_status, top_techniques: Object.entries(tech).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([id, count]) => ({ id, name: DB.TECH_NAME[id] ?? null, count })) };
});
route("GET", `${V}/alerts`, "alerts:read", (_p, q, _b, raw) => {
  let l = DB.ALERTS;
  const st = raw.getAll("status"), sev = raw.getAll("severity");
  if (st.length) l = l.filter((a) => st.includes(a.status));
  if (sev.length) l = l.filter((a) => sev.includes(a.severity));
  if (q.event_type) l = l.filter((a) => a.event_type === q.event_type);
  if (q.technique) l = l.filter((a) => a.attack_techniques.includes(q.technique));
  if (q.asset_id) l = l.filter((a) => a.asset?.id === q.asset_id);
  if (q.q) l = l.filter((a) => a.title.toLowerCase().includes(q.q.toLowerCase()));
  if (q.since) l = l.filter((a) => a.created_at >= new Date(q.since).toISOString());
  return paginate(l.map(alertSummary), q);
});
route("GET", `${V}/alerts/{id}`, "alerts:read", (p) => alertDetail(find(DB.ALERTS, "id", p.id, "Alert")));
const pushAlertAudit = (a, action, details) => a.timeline.push(pickKeys(audit(action, "alert", a.id, details), ["ts", "action", "actor_display", "outcome", "details"]));
route("POST", `${V}/alerts/{id}/transition`, "alerts:write", (p, _q, b) => {
  const a = find(DB.ALERTS, "id", p.id, "Alert");
  ensureKeys(b, ["to", "note"]);
  if (!(ALERT_FLOW[a.status] ?? []).includes(b.to)) fail(409, "invalid_transition", `An alert cannot move from ${a.status} to ${b.to}`);
  const from = a.status;
  a.status = b.to;
  pushAlertAudit(a, "alert.transition", { from, to: b.to, note: b.note ?? null });
  broadcast("alert.updated", alertSummary(a));
  return alertDetail(a);
});
route("POST", `${V}/alerts/{id}/assign`, "alerts:write", (p, _q, b) => {
  const a = find(DB.ALERTS, "id", p.id, "Alert");
  ensureKeys(b, ["assignee_id"]);
  if (!("assignee_id" in b)) v422(["body", "assignee_id"], "Field required", "missing");
  const u = b.assignee_id === null ? null : DB.USERS.find((x) => x.id === b.assignee_id) ?? v422(["body", "assignee_id"], "unknown or inactive user", "unknown_user");
  const from = a.assignee?.id ?? null;
  a.assignee = u ? { id: u.id, display_name: u.display_name } : null;
  pushAlertAudit(a, "alert.assign", { from, to: u?.id ?? null });
  broadcast("alert.updated", alertSummary(a));
  return alertDetail(a);
});
route("PATCH", `${V}/alerts/{id}`, "alerts:write", (p, _q, b) => {
  const a = find(DB.ALERTS, "id", p.id, "Alert");
  ensureKeys(b, ["tags", "attack_techniques"]);
  const changes = {};
  if (b.tags != null) {
    const tags = Array.from(new Set(b.tags.map((t) => String(t).trim().toLowerCase())));
    tags.forEach((t, i) => { if (!/^[a-z0-9:._-]{1,64}$/.test(t)) v422(["body", "tags", i], "invalid tag", "invalid_tag"); });
    changes.tags = { from: a.tags, to: tags };
    a.tags = tags;
  }
  if (b.attack_techniques != null) {
    const ts = Array.from(new Set(b.attack_techniques));
    ts.forEach((t, i) => { if (!DB.TECH_NAME[t]) v422(["body", "attack_techniques", i], `unknown technique ${t}`, "unknown_technique"); });
    changes.attack_techniques = { from: a.attack_techniques, to: ts };
    a.attack_techniques = ts;
  }
  pushAlertAudit(a, "alert.update", { changes });
  broadcast("alert.updated", alertSummary(a));
  return alertDetail(a);
});

// rules
route("GET", `${V}/rules/schema`, "rules:read", () => RULE_SCHEMA);
route("POST", `${V}/rules/test`, "rules:write", (_p, _q, b) => {
  ensureKeys(b, ["rule", "event"]);
  validateRuleBody(b.rule ?? {}, ["body", "rule"]);
  const ev = b.event ?? {};
  ensureKeys(ev, ["event_type", "payload", "asset_id"], ["body", "event"]);
  const r = b.rule;
  const payload = ev.payload ?? {};
  if (ev.event_type !== r.event_type) return { matched: false, risk_score: 0, severity: "info", reasons: [`the rule applies to ${r.event_type} events, not ${ev.event_type}`] };
  const assetId = ev.asset_id ?? payload.asset_id;
  const asset = assetId ? DB.ASSETS.find((a) => a.id === assetId) ?? (ev.asset_id ? v422(["body", "event", "asset_id"], "unknown asset", "unknown_asset") : null) : null;
  const risk = riskFor(r.event_type, payload, asset);
  const ctx = { risk_score: risk, severity: sevFromScore(risk) };
  for (const [field, key] of Object.entries(PAYLOAD_MAP)) if (key in payload) ctx[field] = payload[key];
  if ("kev_ransomware" in payload) ctx["cve.ransomware"] = payload.kev_ransomware === true || payload.kev_ransomware === "Known";
  if (asset) Object.assign(ctx, { "asset.criticality": asset.criticality, "asset.internet_facing": asset.internet_facing, "asset.environment": asset.environment, "asset.type": asset.type, "asset.tags": asset.tags });
  const reasons = [];
  const empty = !r.conditions || Object.keys(r.conditions).length === 0;
  const matched = empty ? true : evaluate(r.conditions, ctx, reasons);
  let sev = sevFromScore(risk);
  if (r.severity_floor && SEV_ORDER.indexOf(sev) < SEV_ORDER.indexOf(r.severity_floor)) sev = r.severity_floor;
  if (r.severity_override) sev = r.severity_override;
  return { matched, risk_score: risk, severity: sev, reasons: empty ? ["no conditions: every event of this type matches"] : reasons };
});
route("GET", `${V}/rules`, "rules:read", () => [...DB.RULES].sort((a, b) => a.name.localeCompare(b.name)));
route("POST", `${V}/rules`, "rules:write", (_p, _q, b) => {
  validateRuleBody(b);
  if (b.version !== undefined) v422(["body", "version"], "Extra inputs are not permitted", "extra_forbidden");
  if (DB.RULES.some((r) => r.name === b.name.trim())) fail(409, "conflict", "A rule with this name already exists");
  const r = ruleFrom(b);
  DB.RULES.push(r);
  audit("rule.create", "rule", r.id, { name: r.name });
  return [201, r];
});
route("GET", `${V}/rules/{id}`, "rules:read", (p) => find(DB.RULES, "id", p.id, "Rule"));
route("PUT", `${V}/rules/{id}`, "rules:write", (p, _q, b) => {
  const r = find(DB.RULES, "id", p.id, "Rule");
  if (!b || !Number.isInteger(b.version)) v422(["body", "version"], "Field required", "missing");
  if (b.version !== r.version) fail(409, "conflict", "The rule was changed by someone else; reload it and retry", { current_version: r.version });
  validateRuleBody(b);
  if (DB.RULES.some((x) => x.id !== r.id && x.name === b.name.trim())) fail(409, "conflict", "A rule with this name already exists");
  Object.assign(r, ruleFrom(b, r));
  audit("rule.update", "rule", r.id, { version: r.version });
  return r;
});
route("DELETE", `${V}/rules/{id}`, "rules:write", (p) => { const r = find(DB.RULES, "id", p.id, "Rule"); DB.RULES.splice(DB.RULES.indexOf(r), 1); audit("rule.delete", "rule", r.id); return [204]; });

// channels
route("GET", `${V}/channels`, "channels:read", () => [...DB.CHANNELS].sort((a, b) => a.name.localeCompare(b.name)));
function upsertChannel(b, prev) {
  ensureKeys(b, ["type", "name", "enabled", "min_severity", "config", "secret"]);
  const type = b.type ?? prev?.type;
  const name = requireStr(b, "name", 1, 100).replace(/\s+/g, " ");
  validateChannel(b, type);
  const needsSecret = ["slack", "webhook", "splunk_hec", "telegram"].includes(type);
  if (needsSecret && !b.secret && !(prev?.has_secret && prev.type === type)) v422(["body", "secret"], `${type} channels require a secret`, "value_error");
  if (DB.CHANNELS.some((c) => c.name === name && c.id !== prev?.id)) fail(409, "conflict", "A channel with this name already exists");
  const now = new Date().toISOString();
  const c = prev ?? { id: uuid(`ch-${now}-${name}`), created_at: now };
  const secretKept = !needsSecret ? false : b.secret ? true : prev?.has_secret ?? false;
  Object.assign(c, { type, name, enabled: b.enabled ?? true, min_severity: b.min_severity ?? "low", config: b.config ?? {}, has_secret: secretKept, secret_fingerprint: b.secret ? createHash("sha256").update(b.secret).digest("hex").slice(0, 8) : secretKept ? prev?.secret_fingerprint : null, updated_at: now });
  return c;
}
route("POST", `${V}/channels`, "channels:write", (_p, _q, b) => { const c = upsertChannel(b); DB.CHANNELS.push(c); audit("channel.create", "channel", c.id, { type: c.type }); return [201, c]; });
route("PUT", `${V}/channels/{id}`, "channels:write", (p, _q, b) => { const c = upsertChannel(b, find(DB.CHANNELS, "id", p.id, "Channel")); audit("channel.update", "channel", c.id, { type: c.type }); return c; });
route("DELETE", `${V}/channels/{id}`, "channels:write", (p) => { const c = find(DB.CHANNELS, "id", p.id, "Channel"); DB.CHANNELS.splice(DB.CHANNELS.indexOf(c), 1); audit("channel.delete", "channel", c.id); return [204]; });
route("POST", `${V}/channels/{id}/test`, "channels:write", (p) => {
  const c = find(DB.CHANNELS, "id", p.id, "Channel");
  audit("channel.test", "channel", c.id);
  return c.type === "webhook" ? { ok: false, error: "HTTP 502 from soar.example.com" } : { ok: true };
});

// reports
function validateDef(b) {
  ensureKeys(b, ["name", "report_type", "format", "schedule_cron", "timezone", "filters", "recipient_channel_ids", "enabled"]);
  requireStr(b, "name", 1, 100);
  if (!["executive_summary", "alert_digest", "ioc_digest", "kev_exposure", "breach_exposure"].includes(b.report_type)) v422(["body", "report_type"], "invalid report type", "enum");
  if (!["pdf", "csv"].includes(b.format)) v422(["body", "format"], "invalid format", "enum");
  if (b.schedule_cron) {
    const parts = b.schedule_cron.trim().split(/\s+/);
    if (parts.length !== 5) v422(["body", "schedule_cron"], "Value error, cron must have 5 fields", "value_error");
    if (parts[0] === "*" || parts[0].includes("/") || parts[0].includes(",")) v422(["body", "schedule_cron"], "Value error, schedules more frequent than hourly are not allowed", "value_error");
  }
  if (b.timezone && !/^[A-Za-z_]+(\/[A-Za-z_+-]+)*$/.test(b.timezone)) v422(["body", "timezone"], "Value error, unknown timezone", "value_error");
  for (const id of b.recipient_channel_ids ?? []) if (!DB.CHANNELS.some((c) => c.id === id)) v422(["body", "recipient_channel_ids"], "unknown channel id");
}
const defFrom = (b, prev) => {
  const now = new Date().toISOString();
  const filters = Object.fromEntries(Object.entries({ attach: false, ...(b.filters ?? {}) }).filter(([, v]) => v != null));
  return { id: prev?.id ?? uuid(`rd-${now}-${b.name}`), name: b.name.trim().replace(/\s+/g, " "), report_type: b.report_type, format: b.format, schedule_cron: b.schedule_cron || null, timezone: b.timezone ?? "UTC", filters, recipient_channel_ids: b.recipient_channel_ids ?? [], enabled: b.enabled ?? true, last_run_at: prev?.last_run_at ?? null, next_run_at: b.schedule_cron && (b.enabled ?? true) ? new Date(Date.now() + D).toISOString() : null, created_by: prev?.created_by ?? ME().user.id, created_at: prev?.created_at ?? now, updated_at: now };
};
route("GET", `${V}/report-definitions`, "reports:read", () => [...DB.REPORT_DEFS].sort((a, b) => a.name.localeCompare(b.name)));
route("POST", `${V}/report-definitions`, "reports:write", (_p, _q, b) => { validateDef(b); if (DB.REPORT_DEFS.some((d) => d.name === b.name.trim())) fail(409, "conflict", "A report definition with this name already exists"); const d = defFrom(b); DB.REPORT_DEFS.push(d); audit("report_definition.create", "report_definition", d.id); return [201, d]; });
route("PUT", `${V}/report-definitions/{id}`, "reports:write", (p, _q, b) => { const prev = find(DB.REPORT_DEFS, "id", p.id, "Report definition"); validateDef(b); Object.assign(prev, defFrom(b, prev)); audit("report_definition.update", "report_definition", prev.id); return prev; });
route("DELETE", `${V}/report-definitions/{id}`, "reports:write", (p) => { const d = find(DB.REPORT_DEFS, "id", p.id, "Report definition"); DB.REPORT_DEFS.splice(DB.REPORT_DEFS.indexOf(d), 1); return [204]; });
route("POST", `${V}/reports/generate`, "reports:write", (_p, _q, b) => {
  ensureKeys(b, ["report_type", "format", "period_start", "period_end"]);
  if (!["executive_summary", "alert_digest", "ioc_digest", "kev_exposure", "breach_exposure"].includes(b.report_type)) v422(["body", "report_type"], "invalid report type", "enum");
  if (!["pdf", "csv"].includes(b.format)) v422(["body", "format"], "invalid format", "enum");
  const end = b.period_end ? new Date(b.period_end) : new Date();
  const start = b.period_start ? new Date(b.period_start) : new Date(end.getTime() - 7 * D);
  if (!(start < end)) v422(["body"], "Value error, period_start must be before period_end", "value_error");
  const r = { id: uuid(`report-${Date.now()}`), definition_id: null, report_type: b.report_type, format: b.format, status: "pending", size_bytes: null, sha256: null, period_start: start.toISOString(), period_end: end.toISOString(), created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 90 * D).toISOString(), error: null };
  DB.REPORTS.unshift(r);
  setTimeout(() => { const body = reportBody(r); Object.assign(r, { status: "done", size_bytes: body.length, sha256: createHash("sha256").update(body).digest("hex") }); }, 2500);
  audit("report.generate", "report", r.id, { report_type: r.report_type });
  return [202, { report_id: r.id }];
});
route("GET", `${V}/reports`, "reports:read", (_p, q) => {
  let l = sortCreatedDesc(DB.REPORTS);
  for (const k of ["report_type", "format", "status", "definition_id"]) if (q[k]) l = l.filter((r) => r[k] === q[k]);
  return paginate(l, q);
});
function reportBody(r) {
  if (r.format === "csv") return Buffer.from(["section,metric,value", "alerts,open_critical,3", "alerts,new_24h,12", "vulns,kev_added_7d,3", "exposures,open,14"].join("\r\n") + "\r\n");
  const text = `SentinelCTI ${r.report_type.replace(/_/g, " ")} ${r.period_start?.slice(0, 10)} to ${r.period_end?.slice(0, 10)}`;
  const stream = `BT /F1 18 Tf 50 780 Td (${text}) Tj ET`;
  const objs = ["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>", `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"];
  let pdf = "%PDF-1.4\n";
  const offs = objs.map((o, i) => { const off = pdf.length; pdf += `${i + 1} 0 obj\n${o}\nendobj\n`; return off; });
  const x = pdf.length;
  pdf += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n${offs.map((o) => String(o).padStart(10, "0") + " 00000 n \n").join("")}trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${x}\n%%EOF\n`;
  return Buffer.from(pdf);
}
route("GET", `${V}/reports/{id}/download`, "reports:read", (p) => {
  const r = DB.REPORTS.find((x) => x.id === p.id);
  if (!r || r.status !== "done") fail(404, "not_found", "Report not found or expired");
  audit("report.download", "report", r.id);
  const end = (r.period_end ?? r.created_at).slice(0, 10).replace(/-/g, "");
  return { __file: reportBody(r), type: r.format === "pdf" ? "application/pdf" : "text/csv; charset=utf-8", name: `sentinelcti-${r.report_type}-${end}.${r.format}` };
});

// dashboard & stream
route("GET", `${V}/dashboard/summary`, "dashboard:read", () => {
  const open_by_severity = Object.fromEntries(DB.SEVERITIES.map((s) => [s, 0]));
  for (const a of DB.ALERTS) if (OPEN_ALERT.includes(a.status)) open_by_severity[a.severity]++;
  const by_type = Object.fromEntries(["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"].map((t) => [t, 0]));
  const active = DB.IOCS.filter((i) => i.status === "active");
  for (const i of active) by_type[i.type]++;
  const open = DB.MATCHES.filter((m) => m.status === "open");
  return {
    alerts: { open_by_severity, new_24h: DB.ALERTS.filter((a) => a.created_at >= iso(D)).length },
    iocs: { active: active.length, new_24h: DB.IOCS.filter((i) => i.created_at >= iso(D)).length, by_type },
    vulns: { kev_total: DB.VULNS.filter((v) => v.kev).length, kev_added_7d: DB.VULNS.filter((v) => v.kev && v.kev_date_added >= DB.day(7)).length, open_matches: open.length, critical_open_matches: open.filter((m) => (DB.VULNS.find((v) => v.cve_id === m.cve_id)?.cvss_score ?? 0) >= 9).length },
    exposures: { open: DB.EXPOSURES.filter((e) => OPEN_EXP.includes(e.status)).length, new_7d: DB.EXPOSURES.filter((e) => e.first_detected_at >= iso(7 * D)).length },
    feeds: [...DB.FEEDS].sort((a, b) => (a.key < b.key ? -1 : 1)).map((f) => { const o = feedOut(f); return { key: o.key, name: o.name, status: o.status, last_success_at: o.last_success_at }; }),
    generated_at: new Date().toISOString(),
  };
});
route("GET", `${V}/dashboard/timeseries`, "dashboard:read", (_p, q) => {
  if (!["alerts", "iocs", "exposures", "kev"].includes(q.metric)) v422(["query", "metric"], "Input should be 'alerts', 'iocs', 'exposures' or 'kev'", q.metric ? "enum" : "missing");
  const days = Number(q.days ?? 14);
  if (!Number.isInteger(days) || days < 1 || days > 90) v422(["query", "days"], "Input should be between 1 and 90", "less_than_equal");
  const keys = q.metric === "iocs" ? ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"] : q.metric === "kev" ? [] : DB.SEVERITIES;
  const R2 = DB.rng(q.metric.length * 97 + days);
  const points = [];
  for (let i = days - 1; i >= 0; i--) {
    const date = new Date(NOW - i * D).toISOString().slice(0, 10);
    const breakdown = {};
    let total = 0;
    if (q.metric === "kev") total = DB.VULNS.filter((v) => v.kev_date_added === date).length + (R2() > 0.7 ? 1 : 0);
    else for (const k of keys) {
      const base = q.metric === "alerts" ? { critical: 1, high: 3, medium: 5, low: 4, info: 2 }[k] : q.metric === "exposures" ? { critical: 0.3, high: 1, medium: 1.5, low: 0.6, info: 0.2 }[k] : { ipv4: 60, ipv6: 4, domain: 45, url: 80, md5: 12, sha1: 8, sha256: 35 }[k];
      const n = Math.max(0, Math.round(base * (0.4 + R2() * 1.4)));
      breakdown[k] = n;
      total += n;
    }
    points.push({ date, total, breakdown });
  }
  return { metric: q.metric, days, points };
});
route("GET", `${V}/stream`, "dashboard:read", () => ({ __sse: true }));

// ---------- dispatcher ----------
function send(res, status, body, headers = {}) {
  const data = body === undefined ? "" : JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers, ...(data ? { "Content-Length": Buffer.byteLength(data) } : {}) });
  res.end(data);
}

export async function handle(req, res) {
  const url = new URL(req.url, "http://mock.local");
  const requestId = randomBytes(8).toString("hex");
  res.setHeader("X-Request-ID", requestId);
  const q = Object.fromEntries(url.searchParams);
  try {
    const r = routes.find((x) => x.method === req.method && x.re.test(url.pathname));
    if (!r) {
      if (routes.some((x) => x.re.test(url.pathname))) fail(405, "method_not_allowed", "Method Not Allowed");
      fail(404, "not_found", "Not Found");
    }
    if (r.perm !== "public") {
      if (!S.loggedIn) fail(401, "unauthenticated", "Authentication required");
      if (!["GET", "HEAD", "OPTIONS"].includes(req.method) && req.headers["x-csrf-token"] !== S.csrf) fail(403, "csrf_failed", "Missing or invalid CSRF token");
      if (r.perm !== "auth" && !can(r.perm)) { audit("authz.denied", "route", url.pathname, { permission: r.perm }, "denied"); fail(403, "forbidden", "You do not have permission to perform this action"); }
    }
    const m = r.re.exec(url.pathname);
    const params = Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])]));
    const body = ["POST", "PUT", "PATCH", "DELETE"].includes(req.method) ? await readBody(req) : undefined;
    const out = await r.handler(params, q, body, url.searchParams);
    if (out && out.__redirect) { res.writeHead(302, { Location: out.__redirect }); return res.end(); }
    if (out && out.__sse) {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store, no-transform", "X-Accel-Buffering": "no", Connection: "keep-alive" });
      res.write(": keepalive\n\n");
      sseClients.add(res);
      const ka = setInterval(() => res.write(": keepalive\n\n"), 15000);
      const max = setTimeout(() => res.end(), 300000);
      req.on("close", () => { clearInterval(ka); clearTimeout(max); sseClients.delete(res); });
      return;
    }
    if (out && out.__file !== undefined) {
      const buf = Buffer.isBuffer(out.__file) ? out.__file : Buffer.from(out.__file);
      res.writeHead(200, { "Content-Type": out.type, "Content-Disposition": `attachment; filename="${out.name}"`, "Content-Length": buf.length, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...(out.headers ?? {}) });
      return res.end(buf);
    }
    if (Array.isArray(out) && typeof out[0] === "number") return out[0] === 204 ? (res.writeHead(204), res.end()) : send(res, out[0], out[1]);
    return send(res, 200, out);
  } catch (e) {
    if (e instanceof HttpError) {
      const err = { code: e.code, message: e.message, request_id: requestId, ...(e.details !== undefined ? { details: e.details } : {}) };
      return send(res, e.status, { error: err }, e.headers ?? {});
    }
    console.error(e);
    return send(res, 500, { error: { code: "internal_error", message: "Internal server error", request_id: requestId } });
  }
}

export function createMockServer({ role } = {}) {
  if (role) S.role = role;
  const server = http.createServer((req, res) => void handle(req, res));
  let timer;
  server.on("listening", () => { timer = setInterval(streamTick, Number(process.env.MOCK_STREAM_MS ?? 5000)); });
  server.on("close", () => { clearInterval(timer); for (const c of sseClients) c.end(); sseClients.clear(); });
  return server;
}
export const mockState = S;

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  // Loopback only (IPv4 and IPv6) so "localhost" works whichever address it resolves to; never all interfaces.
  const port = Number(process.env.MOCK_PORT ?? 4010);
  const server = createMockServer();
  const v6 = http.createServer((req, res) => void handle(req, res));
  server.listen(port, "127.0.0.1", () => console.log(`SentinelCTI mock API on http://localhost:${port} (role=${S.role})`));
  v6.on("error", () => {}); // no IPv6 loopback available: IPv4 is enough
  v6.listen(port, "::1");
  const stop = () => {
    v6.close();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1000).unref();
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}
