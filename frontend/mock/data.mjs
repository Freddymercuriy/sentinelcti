// Deterministic fake data for the SentinelCTI mock API (example organisation "ExampleCo").
// Org assets use example.com and RFC 5737 / 2001:db8:: documentation addresses. IOC infrastructure uses
// reserved names (.example.net, .test) and the 198.18.0.0/15 benchmark range so nothing points at a real host.
import { createHash } from "node:crypto";

export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const R = rng(20261202);
const pick = (arr) => arr[Math.floor(R() * arr.length)];
const int = (lo, hi) => lo + Math.floor(R() * (hi - lo + 1));
const hex = (n) => Array.from({ length: n }, () => "0123456789abcdef"[int(0, 15)]).join("");
const uuid = (prefix) => {
  const h = createHash("sha256").update(prefix).digest("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
export { uuid };

export const NOW = Math.floor(Date.now() / 60000) * 60000;
export const iso = (msAgo) => new Date(NOW - msAgo).toISOString().replace(/\.\d{3}Z$/, "Z");
export const H = 3600e3;
export const D = 24 * H;
export const day = (dAgo) => iso(dAgo * D).slice(0, 10);

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const sevFromScore = (s) => (s >= 90 ? "critical" : s >= 70 ? "high" : s >= 40 ? "medium" : s >= 15 ? "low" : "info");

// ---------------- users ----------------
export const USERS = [
  { id: uuid("user-admin"), display_name: "Ana Admin", email: "ana.admin@example.com", roles: ["admin"], last_login_at: iso(2 * H) },
  { id: uuid("user-analyst"), display_name: "Sam Analyst", email: "sam.analyst@example.com", roles: ["analyst"], last_login_at: iso(20 * 60e3) },
  { id: uuid("user-analyst2"), display_name: "Lee Responder", email: "lee.responder@example.com", roles: ["analyst"], last_login_at: iso(5 * H) },
  { id: uuid("user-viewer"), display_name: "Vera Viewer", email: "vera.viewer@example.com", roles: ["viewer"], last_login_at: iso(3 * D) },
];

// ---------------- assets ----------------
const asset = (key, o) => ({
  id: uuid(`asset-${key}`),
  display_name: null,
  owner_team: "SecOps",
  criticality: 3,
  environment: "prod",
  internet_facing: false,
  tags: [],
  verified: false,
  verified_at: null,
  verification_method: null,
  monitor_hibp: false,
  monitor_asm: false,
  monitor_brand: false,
  software: [],
  created_at: iso(120 * D),
  updated_at: iso(10 * D),
  ...o,
});
const sw = (key, vendor, product, version, cpe23 = null) => ({ id: uuid(`sw-${key}`), vendor, product, version, cpe23 });
const verified = (method, dAgo) => ({ verified: true, verification_method: method, verified_at: iso(dAgo * D) });

export const ASSETS = [
  asset("example.com", { type: "domain", value: "example.com", display_name: "Primary domain", criticality: 5, internet_facing: true, tags: ["crown-jewel"], ...verified("dns_txt", 90), monitor_hibp: true, monitor_asm: true, monitor_brand: true }),
  asset("corp", { type: "domain", value: "corp.example.com", display_name: "Corporate directory", criticality: 4, environment: "corp", ...verified("hibp_verified", 80), monitor_hibp: true }),
  asset("shop", { type: "hostname", value: "shop.example.com", display_name: "Web shop", criticality: 4, internet_facing: true, owner_team: "E-commerce", tags: ["pci"], ...verified("dns_txt", 60), monitor_asm: true, software: [sw("shop-nginx", "f5", "nginx", "1.24.0", "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*")] }),
  asset("vpn", { type: "hostname", value: "vpn.example.com", display_name: "Remote access VPN", criticality: 5, internet_facing: true, tags: ["edge"], ...verified("dns_txt", 70), software: [sw("vpn-fortios", "fortinet", "fortios", "7.2.4", "cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*")] }),
  asset("fw", { type: "ipv4", value: "192.0.2.10", display_name: "fw-edge-01", criticality: 5, internet_facing: true, owner_team: "Network", tags: ["edge", "firewall"], ...verified("ipam_import", 100), software: [sw("fw-panos", "paloaltonetworks", "pan-os", "10.2.9", "cpe:2.3:o:paloaltonetworks:pan-os:10.2.9:*:*:*:*:*:*:*")] }),
  asset("mailgw", { type: "ipv4", value: "203.0.113.25", display_name: "mail-gw-01", criticality: 4, internet_facing: true, owner_team: "Messaging", ...verified("ipam_import", 100), software: [sw("ivanti", "ivanti", "connect_secure", "22.7"), sw("exchange", "microsoft", "exchange_server", "2019")] }),
  asset("dmz", { type: "cidr", value: "198.51.100.0/24", display_name: "DMZ range", criticality: 3, internet_facing: true, owner_team: "Network", ...verified("registrar_record", 150) }),
  asset("v6", { type: "ipv6", value: "2001:db8::10", display_name: "api-gw-v6", criticality: 3, internet_facing: true, ...verified("ipam_import", 40) }),
  asset("payroll", { type: "application", value: "payroll-portal", display_name: "Payroll portal", criticality: 4, owner_team: "HR IT", ...verified("manual_approval", 30), software: [sw("citrix", "citrix", "netscaler_adc", "13.1"), sw("confluence", "atlassian", "confluence_data_center", "8.3.2")] }),
  asset("brand", { type: "brand", value: "ExampleCo", display_name: "ExampleCo brand", criticality: 2 }),
  asset("dev", { type: "domain", value: "dev.example.com", display_name: "Developer sandbox", criticality: 2, environment: "dev" }),
  asset("staging", { type: "hostname", value: "staging.example.com", criticality: 2, environment: "staging", software: [sw("stg-log4j", "apache", "log4j", "2.14.1")] }),
];
const A = Object.fromEntries(ASSETS.map((a) => [a.value, a]));

// ---------------- ATT&CK ----------------
export const TECHNIQUES = [
  ["T1003", "OS Credential Dumping", ["credential-access"]],
  ["T1059", "Command and Scripting Interpreter", ["execution"]],
  ["T1059.001", "PowerShell", ["execution"]],
  ["T1071", "Application Layer Protocol", ["command-and-control"]],
  ["T1071.001", "Web Protocols", ["command-and-control"]],
  ["T1078", "Valid Accounts", ["defense-evasion", "persistence", "privilege-escalation", "initial-access"]],
  ["T1105", "Ingress Tool Transfer", ["command-and-control"]],
  ["T1110", "Brute Force", ["credential-access"]],
  ["T1110.004", "Credential Stuffing", ["credential-access"]],
  ["T1133", "External Remote Services", ["persistence", "initial-access"]],
  ["T1190", "Exploit Public-Facing Application", ["initial-access"]],
  ["T1204", "User Execution", ["execution"]],
  ["T1204.002", "Malicious File", ["execution"]],
  ["T1486", "Data Encrypted for Impact", ["impact"]],
  ["T1566", "Phishing", ["initial-access"]],
  ["T1566.001", "Spearphishing Attachment", ["initial-access"]],
  ["T1566.002", "Spearphishing Link", ["initial-access"]],
  ["T1573", "Encrypted Channel", ["command-and-control"]],
  ["T1589.001", "Credentials", ["reconnaissance"]],
].map(([id, name, tactics]) => ({
  id,
  name,
  tactics,
  is_subtechnique: id.includes("."),
  url: `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`,
}));
export const TECH_NAME = Object.fromEntries(TECHNIQUES.map((t) => [t.id, t.name]));

// ---------------- vulnerabilities ----------------
const KEV = [
  ["CVE-2024-3400", 10.0, "paloaltonetworks", "pan-os", "Palo Alto Networks PAN-OS Command Injection Vulnerability", "Known", ["CWE-77"], 230, "fw"],
  ["CVE-2024-21762", 9.8, "fortinet", "fortios", "Fortinet FortiOS Out-of-Bound Write Vulnerability", "Known", ["CWE-787"], 290, "vpn"],
  ["CVE-2023-4966", 9.4, "citrix", "netscaler_adc", "Citrix NetScaler ADC and Gateway Buffer Overflow Vulnerability", "Known", ["CWE-119"], 410, "payroll"],
  ["CVE-2023-46805", 8.2, "ivanti", "connect_secure", "Ivanti Connect Secure Authentication Bypass Vulnerability", "Known", ["CWE-287"], 330, "mailgw"],
  ["CVE-2024-21887", 9.1, "ivanti", "connect_secure", "Ivanti Connect Secure Command Injection Vulnerability", "Known", ["CWE-77"], 330, "mailgw"],
  ["CVE-2021-44228", 10.0, "apache", "log4j", "Apache Log4j2 Remote Code Execution Vulnerability", "Known", ["CWE-917", "CWE-502"], 1080, "staging"],
  ["CVE-2023-22515", 10.0, "atlassian", "confluence_data_center", "Atlassian Confluence Data Center Broken Access Control Vulnerability", "Unknown", ["CWE-20"], 420, "payroll"],
  ["CVE-2023-34362", 9.8, "progress", "moveit_transfer", "Progress MOVEit Transfer SQL Injection Vulnerability", "Known", ["CWE-89"], 540, null],
  ["CVE-2023-20198", 10.0, "cisco", "ios_xe", "Cisco IOS XE Web UI Privilege Escalation Vulnerability", "Unknown", ["CWE-420"], 410, null],
  ["CVE-2024-1709", 10.0, "connectwise", "screenconnect", "ConnectWise ScreenConnect Authentication Bypass Vulnerability", "Known", ["CWE-288"], 280, null],
  ["CVE-2022-41040", 8.8, "microsoft", "exchange_server", "Microsoft Exchange Server Server-Side Request Forgery Vulnerability", "Known", ["CWE-918"], 790, "mailgw"],
  ["CVE-2023-44487", 7.5, "ietf", "http", "HTTP/2 Rapid Reset Attack Vulnerability", "Unknown", ["CWE-400"], 415, "shop"],
  ["CVE-2024-47575", 9.8, "fortinet", "fortimanager", "Fortinet FortiManager Missing Authentication Vulnerability", "Unknown", ["CWE-306"], 4, null],
  ["CVE-2025-0282", 9.0, "ivanti", "connect_secure", "Ivanti Connect Secure Stack-Based Buffer Overflow Vulnerability", "Unknown", ["CWE-121"], 2, "mailgw"],
  ["CVE-2023-27997", 9.8, "fortinet", "fortios", "Fortinet FortiOS Heap-Based Buffer Overflow Vulnerability", "Known", ["CWE-122"], 6, "vpn"],
];
const sevOfCvss = (s) => (s == null ? null : s >= 9 ? "critical" : s >= 7 ? "high" : s >= 4 ? "medium" : s > 0 ? "low" : "none");
export const VULNS = [];
for (const [cve, score, vendor, product, name, ransom, cwes, addedDaysAgo, assetKey] of KEV) {
  VULNS.push({
    cve_id: cve,
    description: `${name}. A remote, unauthenticated attacker may exploit this flaw in ${vendor} ${product.replace(/_/g, " ")} to execute arbitrary code or bypass authentication on affected devices. Vendor fixes are available; apply updates or mitigations per vendor instructions.`,
    cvss_score: score,
    cvss_severity: sevOfCvss(score),
    cvss_version: "3.1",
    cvss_vector: score >= 9.5 ? "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" : "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cwe_ids: cwes,
    cpe_criteria: [{ criteria: `cpe:2.3:*:${vendor}:${product}:*:*:*:*:*:*:*:*`, vulnerable: true }],
    reference_urls: [`https://nvd.nist.gov/vuln/detail/${cve}`, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
    kev: true,
    kev_date_added: day(addedDaysAgo),
    kev_due_date: day(addedDaysAgo - 21),
    kev_ransomware: ransom,
    kev_required_action: "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
    kev_vendor: vendor,
    kev_product: product,
    kev_name: name,
    published: iso((addedDaysAgo + 3) * D),
    last_modified: iso(Math.min(addedDaysAgo, 20) * D + int(1, 20) * H),
    _vendor: vendor,
    _product: product,
    _asset: assetKey,
  });
}
const NONKEV_PRODUCTS = [["f5", "nginx"], ["openbsd", "openssh"], ["apache", "http_server"], ["microsoft", "windows_server_2022"], ["postgresql", "postgresql"], ["openssl", "openssl"], ["wordpress", "wordpress"], ["grafana", "grafana"]];
for (let i = 0; i < 36; i++) {
  const [vendor, product] = pick(NONKEV_PRODUCTS);
  const score = Math.round((2 + R() * 8) * 10) / 10;
  const cve = `CVE-2026-${String(10000 + i * 137).padStart(5, "0")}`;
  VULNS.push({
    cve_id: cve,
    description: `A ${score >= 7 ? "memory corruption" : "input validation"} issue in ${vendor} ${product.replace(/_/g, " ")} allows ${score >= 7 ? "a remote attacker to cause code execution" : "a local user to cause a denial of service"} via crafted input.`,
    cvss_score: score,
    cvss_severity: sevOfCvss(score),
    cvss_version: "3.1",
    cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:H",
    cwe_ids: [pick(["CWE-79", "CWE-787", "CWE-20", "CWE-400", "CWE-416"])],
    cpe_criteria: [{ criteria: `cpe:2.3:a:${vendor}:${product}:*:*:*:*:*:*:*:*`, vulnerable: true }],
    reference_urls: [`https://nvd.nist.gov/vuln/detail/${cve}`],
    kev: false,
    kev_date_added: null,
    kev_due_date: null,
    kev_ransomware: null,
    kev_required_action: null,
    kev_vendor: null,
    kev_product: null,
    kev_name: null,
    published: iso(int(1, 60) * D),
    last_modified: iso(int(0, 30) * D + int(1, 23) * H),
    _vendor: vendor,
    _product: product,
    _asset: vendor === "f5" ? "shop" : null,
  });
}
export const MATCHES = [];
for (const v of VULNS) {
  if (!v._asset) continue;
  const a = Object.values(A).find((x) => x.id === uuid(`asset-${v._asset}`)) ?? ASSETS.find((x) => x.id === uuid(`asset-${v._asset}`));
  if (!a) continue;
  MATCHES.push({
    id: uuid(`match-${v.cve_id}`),
    cve_id: v.cve_id,
    asset_id: a.id,
    asset_value: a.value,
    asset_type: a.type,
    criticality: a.criticality,
    match_type: a.software.some((s) => s.cpe23) ? "cpe" : "vendor_product",
    matched_on: `${v._vendor}:${v._product}`,
    status: v.cve_id === "CVE-2021-44228" ? "mitigated" : v.cve_id === "CVE-2023-44487" ? "accepted_risk" : "open",
    first_matched_at: iso(int(1, 40) * D),
  });
}

// ---------------- feeds ----------------
export const FEEDS = [
  ["nvd", "NIST NVD (CVE API 2.0)", "A", 50, 3600, false, true, "clear"],
  ["cisa_kev", "CISA Known Exploited Vulnerabilities", "A", 50, 3600, false, true, "clear"],
  ["urlhaus", "abuse.ch URLhaus", "B", 80, 900, true, true, "clear"],
  ["malwarebazaar", "abuse.ch MalwareBazaar", "B", 75, 900, true, true, "clear"],
  ["threatfox", "abuse.ch ThreatFox", "B", 75, 900, true, true, "clear"],
  ["otx", "AlienVault OTX", "C", 60, 3600, true, true, "clear"],
  ["misp", "MISP", "B", 70, 3600, true, false, "amber"],
].map(([key, name, reliability, conf, interval, requires_key, enabled, tlp]) => ({
  key,
  name,
  enabled,
  reliability,
  default_confidence: conf,
  interval_seconds: interval,
  requires_key,
  has_key: key !== "misp",
  default_tlp: tlp,
  consecutive_failures: key === "otx" ? 3 : 0,
}));
export const FEED_RUNS = {};
for (const f of FEEDS) {
  FEED_RUNS[f.key] = [];
  if (!f.enabled) continue;
  for (let i = 0; i < 24; i++) {
    const failing = f.key === "otx" && i < 3;
    const started = (i * f.interval_seconds + 120) * 1000;
    const fetched = failing ? 0 : int(20, 900);
    FEED_RUNS[f.key].push({
      id: uuid(`run-${f.key}-${i}`),
      trigger: i === 5 ? "manual" : "schedule",
      status: failing ? "failed" : i === 7 ? "partial" : "success",
      started_at: iso(started),
      finished_at: iso(started - int(5, 90) * 1000),
      fetched,
      created: failing ? 0 : Math.floor(fetched * 0.3),
      updated: failing ? 0 : Math.floor(fetched * 0.6),
      rejected: failing ? 0 : int(0, 9),
      allowlisted: failing ? 0 : int(0, 3),
      error: failing ? "HTTP 503 from otx.alienvault.com after 3 retries" : null,
    });
  }
}

// ---------------- IOCs ----------------
const WORDS = ["secure", "login", "update", "cdn", "verify", "portal", "invoice", "account", "docs", "sync", "auth", "billing"];
const MALWARE = ["Emotet", "QakBot", "AgentTesla", "Cobalt Strike", "LummaStealer", "RedLine", "IcedID", "AsyncRAT"];
const THREATS = ["botnet_cc", "payload_delivery", "malware_download", "phishing"];
const IOC_TECH = ["T1566", "T1566.001", "T1071.001", "T1059.001", "T1105", "T1204.002", "T1573"];
const TYPES = ["domain", "domain", "url", "url", "ipv4", "ipv4", "sha256", "sha256", "md5", "sha1", "ipv6"];
const SRC = { domain: ["urlhaus", "threatfox", "otx"], url: ["urlhaus", "otx"], ipv4: ["threatfox", "otx", "misp"], ipv6: ["otx"], sha256: ["malwarebazaar", "threatfox"], md5: ["malwarebazaar"], sha1: ["malwarebazaar"] };
export const IOCS = [];
for (let i = 0; i < 180; i++) {
  const type = pick(TYPES);
  const dom = `${pick(WORDS)}-${pick(WORDS)}${i}.${pick(["example.net", "example.org", "test"])}`;
  const value =
    type === "domain" ? dom
    : type === "url" ? `http${R() > 0.5 ? "s" : ""}://${dom}/${pick(["gate.php", "wp-content/x.zip", "invoice.html", "dl/payload.bin"])}`
    : type === "ipv4" ? (i % 23 === 0 ? `198.51.100.${int(2, 250)}` : `198.${int(18, 19)}.${int(0, 255)}.${int(1, 254)}`)
    : type === "ipv6" ? `2001:db8:bad::${hex(4)}`
    : type === "sha256" ? hex(64) : type === "sha1" ? hex(40) : hex(32);
  const sources = Array.from(new Set([pick(SRC[type]), ...(R() > 0.7 ? [pick(SRC[type])] : [])])).sort();
  const lastSeen = i < 12 ? int(1, 20) * 60e3 : int(1, 600) * H;
  const status = i % 31 === 7 ? "false_positive" : i % 37 === 11 ? "allowlisted" : lastSeen > 25 * D ? "expired" : "active";
  const family = R() > 0.35 ? [pick(MALWARE)] : [];
  const threat = [pick(THREATS)];
  const confidence = Math.min(100, int(35, 95) + (sources.length > 1 ? 5 : 0));
  const tech = R() > 0.4 ? [pick(IOC_TECH)] : [];
  IOCS.push({
    id: uuid(`ioc-${i}`),
    type,
    value,
    status,
    confidence,
    tlp: sources.includes("misp") ? "amber" : pick(["clear", "clear", "green"]),
    first_seen: iso(lastSeen + int(1, 20) * D),
    last_seen: iso(lastSeen),
    expires_at: iso(lastSeen - 30 * D),
    created_at: iso(lastSeen + int(0, 2) * D),
    sources,
    source_count: sources.length,
    tags: R() > 0.6 ? [pick(["phishing-kit", "c2", "initial-access", "finance-lure", "loader"])] : [],
    threat_types: threat,
    malware_families: family,
    attack_techniques: tech,
    base_confidence: confidence - 5,
    ttl_seconds: type.startsWith("sha") || type === "md5" ? 31536000 : 2592000,
    attributes: type === "url" ? { url_status: pick(["online", "offline"]), host: dom } : type === "ipv4" ? { port: pick([443, 8080, 4444]), asn: `AS${int(1000, 65000)}` } : { file_type: type.startsWith("sha") || type === "md5" ? pick(["exe", "dll", "xlsm", "zip"]) : undefined },
  });
}
export function stixFor(ioc) {
  const pattern =
    ioc.type === "url" ? `[url:value = '${ioc.value}']`
    : ioc.type === "domain" ? `[domain-name:value = '${ioc.value}']`
    : ioc.type === "ipv4" ? `[ipv4-addr:value = '${ioc.value}']`
    : ioc.type === "ipv6" ? `[ipv6-addr:value = '${ioc.value}']`
    : `[file:hashes.'${ioc.type === "sha256" ? "SHA-256" : ioc.type === "sha1" ? "SHA-1" : "MD5"}' = '${ioc.value}']`;
  return {
    type: "indicator",
    spec_version: "2.1",
    id: `indicator--${ioc.id}`,
    created: ioc.first_seen,
    modified: ioc.last_seen,
    name: `${ioc.type}: ${ioc.value}`,
    pattern,
    pattern_type: "stix",
    valid_from: ioc.first_seen,
    valid_until: ioc.expires_at,
    confidence: ioc.confidence,
    labels: [...ioc.threat_types, ...ioc.malware_families.map((m) => m.toLowerCase())],
    object_marking_refs: ["marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"],
  };
}
export function sightingsFor(ioc) {
  const names = Object.fromEntries(FEEDS.map((f) => [f.key, f.name]));
  return ioc.sources.map((s, j) => ({
    source: s,
    source_name: names[s],
    source_ref: s === "urlhaus" ? `urlhaus:${3000000 + j}` : s === "threatfox" ? `threatfox:${1200000 + j}` : null,
    first_seen: ioc.first_seen,
    last_seen: ioc.last_seen,
    times_seen: 1 + j * 3,
    source_confidence: ioc.confidence - j * 5,
    context: { reporter: pick(["abuse_ch", "researcher42", "otx-pulse"]), threat_type: ioc.threat_types[0] },
  }));
}

export const ALLOWLIST = [
  { id: uuid("al-1"), type: "domain_suffix", value: "example.com", reason: "Own domains never block-listed", created_by: USERS[0].id, expires_at: null, created_at: iso(100 * D) },
  { id: uuid("al-2"), type: "cidr", value: "192.0.2.0/24", reason: "Own edge range (documentation net)", created_by: USERS[0].id, expires_at: null, created_at: iso(90 * D) },
  { id: uuid("al-3"), type: "domain", value: "cdn-sync12.example.org", reason: "Vendor CDN false positive, ticket SOC-1182", created_by: USERS[1].id, expires_at: iso(-20 * D), created_at: iso(10 * D) },
  { id: uuid("al-4"), type: "url_prefix", value: "https://docs-portal3.test/", reason: "Internal pen-test infrastructure", created_by: USERS[1].id, expires_at: iso(-3 * D), created_at: iso(2 * D) },
];

// ---------------- breaches & exposures ----------------
export const BREACHES = [
  { name: "StealerLogsJan2026", title: "Stealer Logs, Jan 2026", domain: null, breach_date: day(330), added_date: iso(300 * D), pwn_count: 26_000_000, data_classes: ["Email addresses", "Passwords", "URLs"], is_verified: true, is_sensitive: false, is_stealer_log: true, description: "<p>Credentials captured by <em>info-stealer malware</em> and posted to a Telegram channel. Each entry pairs a website with the email address and password used on it.</p>" },
  { name: "AcmeCloudCRM", title: "Acme Cloud CRM", domain: "acmecrm.example.net", breach_date: day(500), added_date: iso(400 * D), pwn_count: 3_400_000, data_classes: ["Email addresses", "Names", "Passwords", "Phone numbers"], is_verified: true, is_sensitive: false, is_stealer_log: false, description: '<p>In 2025 the CRM vendor <strong>Acme Cloud</strong> suffered a breach exposing bcrypt password hashes. <a href="https://acmecrm.example.net/notice">Vendor notice</a>.</p>' },
  { name: "ExampleForum2024", title: "Example Forum", domain: "forum.example.net", breach_date: day(800), added_date: iso(700 * D), pwn_count: 820_000, data_classes: ["Email addresses", "Usernames", "IP addresses"], is_verified: true, is_sensitive: false, is_stealer_log: false, description: "<p>A hobbyist forum exposed its user table, including email addresses and IP addresses.</p>" },
  { name: "TravelBookings", title: "Travel Bookings Ltd", domain: "travel.example.org", breach_date: day(200), added_date: iso(150 * D), pwn_count: 1_150_000, data_classes: ["Email addresses", "Security questions and answers", "Dates of birth"], is_verified: false, is_sensitive: false, is_stealer_log: false, description: "<p>Unverified dataset allegedly from a travel booking site, including security questions.</p><script>alert(1)</script>" },
  { name: "PhotoShareApp", title: "PhotoShare App", domain: "photoshare.example.org", breach_date: day(40), added_date: iso(12 * D), pwn_count: 410_000, data_classes: ["Email addresses", "Historical passwords"], is_verified: true, is_sensitive: false, is_stealer_log: false, description: "<p>Historical password hashes (MD5) leaked from a photo sharing service.</p>" },
  { name: "PrivateClubX", title: "Private Club X", domain: "club.example.org", breach_date: day(90), added_date: iso(60 * D), pwn_count: 95_000, data_classes: ["Email addresses", "Passwords"], is_verified: true, is_sensitive: true, is_stealer_log: false, description: "<p>Sensitive breach of a private membership site.</p>" },
];
const PEOPLE = ["jane.doe", "john.smith", "maria.garcia", "wei.chen", "olga.ivanova", "peter.kim", "fatima.ali", "lucas.martin", "nina.berg", "omar.haddad", "sara.lopez", "tom.baker", "yuki.tanaka", "li.wang", "anna.kowalska"];
export const maskEmail = (e) => `${e[0]}***@${e.split("@")[1]}`;
const EXP_STATUSES = ["new", "new", "new", "triaged", "triaged", "reset_requested", "reset_completed", "closed", "accepted_risk", "false_positive"];
const breachBase = (b) => (b.is_stealer_log ? 85 : b.data_classes.some((c) => /passwords/i.test(c)) ? 75 : b.data_classes.some((c) => /security questions/i.test(c)) ? 60 : 30);
export const EXPOSURES = [];
for (let i = 0; i < 34; i++) {
  const b = BREACHES[i % BREACHES.length];
  const domainAsset = i % 4 === 0 ? A["corp.example.com"] : A["example.com"];
  const email = `${PEOPLE[i % PEOPLE.length]}${i >= PEOPLE.length ? i : ""}@${domainAsset.value}`;
  const status = EXP_STATUSES[i % EXP_STATUSES.length];
  const base = breachBase(b);
  const factor = Math.round((0.6 + 0.1 * domainAsset.criticality) * 100) / 100;
  const risk = Math.min(100, Math.round(base * factor));
  const detected = (i * 7 + 2) * H;
  EXPOSURES.push({
    id: uuid(`exp-${i}`),
    email,
    email_masked: maskEmail(email),
    asset: { id: domainAsset.id, value: domainAsset.value },
    breach_name: b.name,
    status,
    severity: sevFromScore(risk),
    risk_score: risk,
    first_detected_at: iso(detected),
    assignee_id: status === "new" ? null : USERS[1].id,
    reset_provider: ["reset_requested", "reset_completed", "closed"].includes(status) ? "keycloak" : null,
    reset_ref: ["reset_requested", "reset_completed", "closed"].includes(status) ? `kc-${hex(8)}` : null,
    reset_requested_at: ["reset_requested", "reset_completed", "closed"].includes(status) ? iso(detected - 2 * H) : null,
    reset_completed_at: ["reset_completed", "closed"].includes(status) ? iso(detected - 5 * H) : null,
    accepted_until: status === "accepted_risk" ? iso(-60 * D) : null,
    closed_at: ["closed", "false_positive"].includes(status) ? iso(detected - 6 * H) : null,
    score_breakdown: { model: "exposure", base, asset_criticality: domainAsset.criticality, asset_factor: factor, raw: Math.round(base * factor * 100) / 100 },
    timeline: [],
  });
}

// ---------------- channels, rules ----------------
const fp = () => hex(8);
export const CHANNELS = [
  { id: uuid("ch-slack"), type: "slack", name: "SOC Slack #sec-alerts", enabled: true, min_severity: "high", config: {}, has_secret: true, secret_fingerprint: fp(), created_at: iso(80 * D), updated_at: iso(5 * D) },
  { id: uuid("ch-email"), type: "email", name: "SOC mailbox", enabled: true, min_severity: "medium", config: { recipients: ["soc@example.com", "secops-oncall@example.com"] }, has_secret: false, secret_fingerprint: null, created_at: iso(80 * D), updated_at: iso(30 * D) },
  { id: uuid("ch-syslog"), type: "syslog_cef", name: "SIEM syslog (CEF)", enabled: true, min_severity: "low", config: { host: "siem.example.com", port: 6514, protocol: "tls" }, has_secret: false, secret_fingerprint: null, created_at: iso(70 * D), updated_at: iso(70 * D) },
  { id: uuid("ch-splunk"), type: "splunk_hec", name: "Splunk HEC", enabled: false, min_severity: "low", config: { url: "https://splunk.example.com:8088", index: "sentinel", sourcetype: "sentinel:alert" }, has_secret: true, secret_fingerprint: fp(), created_at: iso(40 * D), updated_at: iso(2 * D) },
  { id: uuid("ch-telegram"), type: "telegram", name: "Telegram regional feed", enabled: false, min_severity: "high", config: { chat_id: "@example_channel", regional_feed: true }, has_secret: true, secret_fingerprint: fp(), created_at: iso(3 * D), updated_at: iso(3 * D) },
  { id: uuid("ch-webhook"), type: "webhook", name: "SOAR webhook", enabled: true, min_severity: "critical", config: { url: "https://soar.example.com/hooks/sentinel" }, has_secret: true, secret_fingerprint: fp(), created_at: iso(20 * D), updated_at: iso(20 * D) },
];
const rule = (key, o) => ({ id: uuid(`rule-${key}`), description: null, enabled: true, severity_floor: null, severity_override: null, attack_techniques: [], channel_ids: [], dedup_window_seconds: 86400, version: 1, created_at: iso(60 * D), updated_at: iso(6 * D), ...o });
export const RULES = [
  rule("kev-crown", { name: "Critical KEV on crown-jewel assets", description: "A CISA KEV vulnerability matches an internet-facing asset of criticality 4 or 5.", event_type: "vuln.asset_match", conditions: { all: [{ field: "cve.kev", op: "eq", value: true }, { field: "asset.criticality", op: "gte", value: 4 }, { any: [{ field: "asset.internet_facing", op: "eq", value: true }, { field: "asset.environment", op: "in", value: ["prod", "corp"] }] }] }, severity_floor: "high", attack_techniques: ["T1190"], channel_ids: [CHANNELS[0].id, CHANNELS[4].id], version: 3 }),
  rule("kev-vendor", { name: "New KEV for our vendors", event_type: "vuln.kev_added", conditions: { all: [{ field: "cve.vendor", op: "in", value: ["fortinet", "paloaltonetworks", "ivanti", "citrix"] }] }, channel_ids: [CHANNELS[1].id] }),
  rule("c2-own", { name: "C2 indicator in our IP space", event_type: "ioc.asset_match", conditions: { all: [{ field: "ioc.threat_types", op: "contains", value: "botnet_cc" }, { field: "ioc.confidence", op: "gte", value: 70 }, { not: { field: "asset.environment", op: "eq", value: "dev" } }] }, severity_override: "critical", attack_techniques: ["T1071.001"], channel_ids: [CHANNELS[0].id], dedup_window_seconds: 3600 }),
  rule("stealer", { name: "Stealer-log or password exposure", event_type: "exposure.detected", conditions: { any: [{ field: "breach.is_stealer_log", op: "eq", value: true }, { field: "breach.data_classes", op: "contains", value: "Passwords" }] }, attack_techniques: ["T1589.001", "T1078"], channel_ids: [CHANNELS[1].id] }),
  rule("feed-fail", { name: "Feed failing repeatedly", event_type: "feed.failed", conditions: { all: [{ field: "feed.consecutive_failures", op: "gte", value: 3 }] }, enabled: false }),
];

// ---------------- alerts ----------------
const ALERT_STATUSES_MIX = ["new", "new", "new", "acknowledged", "in_progress", "resolved", "false_positive", "suppressed", "new", "acknowledged"];
export function makeAlert(i, createdMsAgo) {
  const kind = i % 6;
  const kevs = VULNS.filter((v) => v.kev);
  let a;
  if (kind === 0 || kind === 1) {
    const v = kevs[i % kevs.length];
    const target = ASSETS.find((x) => x.id === uuid(`asset-${v._asset}`)) ?? ASSETS[4];
    const factor = Math.round((0.6 + 0.1 * target.criticality) * 100) / 100;
    const raw = Math.round(v.cvss_score * 10) * factor + 15 + (v.kev_ransomware === "Known" ? 5 : 0);
    const score = Math.min(100, Math.round(raw));
    a = {
      title: `${v.cve_id} (KEV) affects ${target.display_name ?? target.value} ${target.value}`,
      event_type: "vuln.asset_match",
      rule: { id: RULES[0].id, name: RULES[0].name },
      asset: { id: target.id, value: target.value, criticality: target.criticality },
      risk_score: score,
      attack_techniques: ["T1190"],
      cvss_score: v.cvss_score,
      entity_type: "vulnerability",
      entity_id: v.cve_id,
      score_breakdown: { model: "vulnerability", cvss: v.cvss_score, base: Math.round(v.cvss_score * 10), asset_criticality: target.criticality, asset_factor: factor, kev_bonus: 15, ransomware_bonus: v.kev_ransomware === "Known" ? 5 : 0, raw, score, severity_from_score: sevFromScore(score), severity_floor: "high", severity_override: null, severity: sevFromScore(score) },
      evidence: { cve_id: v.cve_id, cvss_score: v.cvss_score, cvss_severity: v.cvss_severity, kev: true, kev_ransomware: v.kev_ransomware, cwe_ids: v.cwe_ids, vendors: [v._vendor], products: [v._product], asset_id: target.id, match_type: "cpe" },
    };
  } else if (kind === 2) {
    const ioc = IOCS.filter((x) => x.type === "ipv4")[i % 20];
    const score = Math.min(100, ioc.confidence + 10);
    a = {
      title: `C2 indicator ${ioc.value} seen for DMZ range 198.51.100.0/24`,
      event_type: "ioc.asset_match",
      rule: { id: RULES[2].id, name: RULES[2].name },
      asset: { id: A["198.51.100.0/24"].id, value: "198.51.100.0/24", criticality: 3 },
      risk_score: score,
      attack_techniques: ["T1071.001"],
      cvss_score: null,
      entity_type: "ioc",
      entity_id: ioc.id,
      score_breakdown: { model: "ioc_match", base: ioc.confidence, c2_bonus: 10, asset_criticality: 3, asset_factor: 0.9, raw: Math.round((ioc.confidence * 0.9 + 10) * 10) / 10, score, severity_from_score: sevFromScore(score), severity_floor: null, severity_override: "critical", severity: "critical" },
      evidence: { ioc_id: ioc.id, type: ioc.type, value: ioc.value, confidence: ioc.confidence, sources: ioc.sources, threat_types: ["botnet_cc"], malware_families: ioc.malware_families, tlp: ioc.tlp, asset_id: A["198.51.100.0/24"].id },
      severity: "critical",
    };
  } else if (kind === 3) {
    const e = EXPOSURES[i % EXPOSURES.length];
    a = {
      title: `Credential exposure: ${e.email_masked} in ${BREACHES.find((b) => b.name === e.breach_name).title}`,
      event_type: "exposure.detected",
      rule: { id: RULES[3].id, name: RULES[3].name },
      asset: { id: e.asset.id, value: e.asset.value, criticality: 5 },
      risk_score: e.risk_score,
      attack_techniques: ["T1589.001", "T1078"],
      cvss_score: null,
      entity_type: "exposure",
      entity_id: e.id,
      score_breakdown: { ...e.score_breakdown, score: e.risk_score, severity_from_score: e.severity, severity_floor: null, severity_override: null, severity: e.severity },
      evidence: { exposure_id: e.id, email_masked: e.email_masked },
    };
  } else if (kind === 4) {
    a = {
      title: "Feed otx failing (3 consecutive failures)",
      event_type: "feed.failed",
      rule: { id: RULES[4].id, name: RULES[4].name },
      asset: null,
      risk_score: 30,
      attack_techniques: [],
      cvss_score: null,
      entity_type: "feed_run",
      entity_id: FEED_RUNS.otx[0].id,
      score_breakdown: { model: "system", base: 30, raw: 30, score: 30, severity_from_score: "low", severity_floor: null, severity_override: null, severity: "low" },
      evidence: { source_key: "otx", run_id: FEED_RUNS.otx[0].id, consecutive_failures: 3, error: "HTTP 503 from otx.alienvault.com after 3 retries" },
    };
  } else {
    const v = kevs[(i + 3) % kevs.length];
    const score = Math.min(100, Math.round(v.cvss_score * 10 * 0.9 + 15));
    a = {
      title: `KEV added: ${v.cve_id} ${v.kev_name}`,
      event_type: "vuln.kev_added",
      rule: { id: RULES[1].id, name: RULES[1].name },
      asset: null,
      risk_score: score,
      attack_techniques: ["T1190"],
      cvss_score: v.cvss_score,
      entity_type: "vulnerability",
      entity_id: v.cve_id,
      score_breakdown: { model: "vulnerability", cvss: v.cvss_score, base: Math.round(v.cvss_score * 10), asset_criticality: null, asset_factor: 0.9, kev_bonus: 15, ransomware_bonus: 0, raw: v.cvss_score * 9 + 15, score, severity_from_score: sevFromScore(score), severity_floor: null, severity_override: null, severity: sevFromScore(score) },
      evidence: { cve_id: v.cve_id, cvss_score: v.cvss_score, kev: true, kev_date_added: v.kev_date_added, kev_due_date: v.kev_due_date, kev_name: v.kev_name, vendors: [v._vendor], products: [v._product] },
    };
  }
  const status = createdMsAgo < 15 * 60e3 ? "new" : ALERT_STATUSES_MIX[i % ALERT_STATUSES_MIX.length];
  const severity = a.severity ?? sevFromScore(a.risk_score);
  const assignee = status === "new" ? null : i % 2 ? { id: USERS[1].id, display_name: USERS[1].display_name } : { id: USERS[2].id, display_name: USERS[2].display_name };
  const created = iso(createdMsAgo);
  const ruleObj = RULES.find((r) => r.id === a.rule?.id);
  return {
    id: uuid(`alert-${i}-${createdMsAgo}`),
    title: a.title,
    severity,
    risk_score: a.risk_score,
    status,
    event_type: a.event_type,
    rule: a.rule,
    asset: a.asset,
    attack_techniques: a.attack_techniques,
    tags: i % 5 === 0 ? ["edge"] : [],
    occurrences: 1 + (i % 4),
    first_seen_at: created,
    last_seen_at: iso(Math.max(0, createdMsAgo - (i % 4) * H)),
    assignee,
    created_at: created,
    summary: `${a.title}. Raised by rule “${a.rule?.name ?? "—"}” on ${a.event_type}.`,
    score_breakdown: a.score_breakdown,
    cvss_score: a.cvss_score,
    entity_type: a.entity_type,
    entity_id: a.entity_id,
    evidence: { event_ids: [10000 + i], attack_sources: Object.fromEntries(a.attack_techniques.map((t) => [t, "rule"])), ...a.evidence },
    notifications: (ruleObj?.channel_ids ?? []).map((cid, k) => {
      const ch = CHANNELS.find((c) => c.id === cid);
      const failed = ch.type === "webhook" && i % 3 === 0;
      return { channel_id: cid, channel_name: ch.name, channel_type: ch.type, status: failed ? "retrying" : "sent", attempts: failed ? 2 : 1, sent_at: failed ? null : iso(createdMsAgo - 4000 - k * 1000), last_error: failed ? "HTTP 502 from soar.example.com" : null };
    }),
    timeline: [
      { ts: created, action: "alert.create", actor_display: "alert engine", outcome: "success", details: { rule_id: a.rule?.id, rule_name: a.rule?.name, event_type: a.event_type, entity_type: a.entity_type, entity_id: a.entity_id, severity, risk_score: a.risk_score } },
      ...(status !== "new" ? [{ ts: iso(createdMsAgo - 20 * 60e3), action: "alert.transition", actor_display: assignee?.display_name ?? "Sam Analyst", outcome: "success", details: { from: "new", to: status, note: null } }] : []),
    ],
  };
}
export const ALERTS = [];
for (let i = 0; i < 64; i++) ALERTS.push(makeAlert(i, i < 4 ? (i + 1) * 4 * 60e3 : (i * 5 + 1) * H + i * 7 * 60e3));

// ---------------- reports ----------------
export const REPORT_DEFS = [
  { id: uuid("rd-exec"), name: "Weekly executive summary", report_type: "executive_summary", format: "pdf", schedule_cron: "0 8 * * 1", timezone: "Europe/Berlin", filters: { attach: true, period_days: 7 }, recipient_channel_ids: [CHANNELS[1].id], enabled: true, last_run_at: iso(2 * D), next_run_at: iso(-5 * D), created_by: USERS[0].id, created_at: iso(60 * D), updated_at: iso(10 * D) },
  { id: uuid("rd-digest"), name: "Daily alert digest", report_type: "alert_digest", format: "csv", schedule_cron: "0 7 * * 1-5", timezone: "UTC", filters: { attach: false, min_severity: "medium", period_days: 1 }, recipient_channel_ids: [CHANNELS[0].id], enabled: true, last_run_at: iso(9 * H), next_run_at: iso(-15 * H), created_by: USERS[1].id, created_at: iso(50 * D), updated_at: iso(50 * D) },
  { id: uuid("rd-kev"), name: "Monthly KEV exposure", report_type: "kev_exposure", format: "pdf", schedule_cron: "0 9 1 * *", timezone: "America/New_York", filters: { attach: true }, recipient_channel_ids: [], enabled: false, last_run_at: null, next_run_at: null, created_by: USERS[0].id, created_at: iso(20 * D), updated_at: iso(20 * D) },
];
export const REPORTS = [];
for (let i = 0; i < 14; i++) {
  const def = REPORT_DEFS[i % 3];
  const status = i === 1 ? "pending" : i === 4 ? "failed" : "done";
  const end = iso(i * D + 8 * H);
  REPORTS.push({
    id: uuid(`report-${i}`),
    definition_id: i % 4 === 3 ? null : def.id,
    report_type: def.report_type,
    format: def.format,
    status,
    size_bytes: status === "done" ? int(12_000, 480_000) : null,
    sha256: status === "done" ? hex(64) : null,
    period_start: iso(i * D + 8 * H + 7 * D),
    period_end: end,
    created_at: end,
    expires_at: iso(i * D - 90 * D),
    error: status === "failed" ? "renderer timed out after 120 s" : null,
  });
}

// ---------------- integrations, governance ----------------
const integ = (name, kind, o) => ({ id: uuid(`int-${name}`), kind, name, config: {}, enabled: true, has_secret: false, secret_fingerprint: null, secret_updated_at: null, created_at: iso(100 * D), updated_at: iso(20 * D), ...o });
export const INTEGRATIONS = [
  integ("abusech", "abusech", { has_secret: true, secret_fingerprint: fp(), secret_updated_at: iso(40 * D), config: { days: 1 } }),
  integ("hibp", "hibp", { has_secret: true, secret_fingerprint: fp(), secret_updated_at: iso(70 * D) }),
  integ("keycloak_admin", "keycloak_admin", { has_secret: true, secret_fingerprint: fp(), secret_updated_at: iso(15 * D), config: { base_url: "https://sso.example.com", realm: "example", client_id: "sentinel-reset" } }),
  integ("misp", "misp", { enabled: false, config: { base_url: "https://misp.example.com", page_size: 500 } }),
  integ("nvd", "nvd", { has_secret: true, secret_fingerprint: fp(), secret_updated_at: iso(90 * D) }),
  integ("otx", "otx", { has_secret: true, secret_fingerprint: fp(), secret_updated_at: iso(30 * D), config: { initial_lookback_days: 1 } }),
  integ("reset_webhook", "reset_webhook", { config: { url: "https://idm.example.com/hooks/reset" } }),
];
export const RETENTION = [
  ["alerts_closed", 395], ["audit_log", 2555], ["event_outbox", 30], ["exposures_closed", 365], ["feed_runs", 180], ["iocs_expired", 180], ["notifications", 90], ["processing_records", 1095], ["reports", 90],
].map(([data_class, retention_days]) => ({ data_class, retention_days, action: data_class === "exposures_closed" ? "anonymize" : "delete", legal_hold: data_class === "audit_log", updated_at: iso(30 * D), updated_by: null }));

export const PROCESSING = [];
for (let i = 0; i < 30; i++) {
  const kind = i % 5;
  const check_type = kind === 0 ? "hibp_domain_search" : kind === 4 ? "report_generation" : "feed_ingest";
  const feed = FEEDS[i % FEEDS.length].key;
  PROCESSING.push({
    id: uuid(`pr-${i}`),
    check_type,
    subject_type: check_type === "hibp_domain_search" ? "asset" : check_type === "report_generation" ? "report" : "feed_source",
    subject_ref: check_type === "hibp_domain_search" ? (i % 2 ? A["corp.example.com"].id : A["example.com"].id) : check_type === "report_generation" ? REPORTS[i % REPORTS.length].id : feed,
    lawful_basis: check_type === "hibp_domain_search" ? "legitimate_interests" : "legitimate_interests",
    purpose: check_type === "hibp_domain_search" ? "Detect compromised employee credentials on verified company domains" : check_type === "report_generation" ? "Scheduled security reporting to the SOC" : "Ingest threat intelligence to protect company assets",
    lia_ref: "LIA-2026-003",
    consent_ref: null,
    performed_by: i % 7 === 0 ? USERS[1].id : null,
    performed_by_system: i % 7 === 0 ? null : "scheduler",
    started_at: iso(i * 5 * H + 60e3),
    finished_at: iso(i * 5 * H),
    outcome: i === 3 ? "failed" : i === 8 ? "partial" : "success",
    result_summary: check_type === "hibp_domain_search" ? { breached_accounts: int(0, 12), new_exposures: int(0, 3) } : check_type === "report_generation" ? { rows: int(10, 400) } : { fetched: int(20, 900), created: int(0, 200) },
    retention_until: iso(-1095 * D + i * 5 * H),
  });
}

const ACTIONS = ["auth.login", "alert.transition", "alert.assign", "ioc.tags", "rule.update", "channel.update", "exposure.transition", "iocs.export", "report.download", "integration.update", "authz.denied", "feed.run"];
export const AUDIT = [];
{
  let prev = "0".repeat(64);
  for (let i = 1; i <= 140; i++) {
    const action = ACTIONS[i % ACTIONS.length];
    const user = USERS[i % USERS.length];
    const row = {
      id: i,
      ts: iso((141 - i) * 47 * 60e3),
      actor_type: action === "feed.run" && i % 2 ? "system" : "user",
      actor_id: action === "feed.run" && i % 2 ? null : user.id,
      actor_display: action === "feed.run" && i % 2 ? "scheduler" : user.display_name,
      action,
      target_type: action.split(".")[0],
      target_id: action.startsWith("alert") ? ALERTS[i % ALERTS.length].id : action.startsWith("exposure") ? EXPOSURES[i % EXPOSURES.length].id : null,
      outcome: action === "authz.denied" ? "denied" : i % 29 === 0 ? "error" : "success",
      ip: `192.0.2.${100 + (i % 20)}`,
      user_agent: "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0",
      request_id: hex(16),
      details: action === "exposure.transition" ? { from: "new", to: "triaged", email_masked: EXPOSURES[i % EXPOSURES.length].email_masked } : action === "alert.transition" ? { from: "new", to: "acknowledged" } : {},
    };
    const hash = createHash("sha256").update(prev + JSON.stringify(row)).digest("hex");
    AUDIT.push({ ...row, hash, prev_hash: prev });
    prev = hash;
  }
}

// ---------------- regional threat feed (Module 8) ----------------
// Synthetic registry: publishers use reserved .example hosts; actor names and report links are invented.
export const REGIONAL_SETTINGS = {
  publication_policy_by_reliability: { A: "auto", B: "auto", C: "auto_labeled", D: "auto_labeled", E: "review", F: "review" },
  thresholds: { immediate_min_severity: "high", region_min_score: 40, region_borderline_score: 20 },
  digest: { time: "09:00", timezone: "Asia/Tashkent", enabled: true },
  global_critical_enabled: true,
  llm: { enabled: false, telegram_content_allowed: false, daily_budget_usd: 0, telegram_legal_ref: null, provider: "ollama", model: null, max_daily_calls: 500 },
  // stage 3: nothing is published until an admin turns this on
  publishing: { enabled: false, enabled_at: null, auto_llm_summary: false },
  updated_by: null,
  updated_at: iso(10 * D),
};
const candidate = (key, name, url, connector, source_type, country_focus, language, suggested_reliability, rationale = null) => ({
  id: uuid(`regional-candidate-${key}`), key, name, url, connector, source_type, country_focus, language, suggested_reliability,
  evidence_url: null, rationale, status: "proposed", decided_by: null, decided_at: null, decision_note: null, source_key: null,
});
export const REGIONAL_CANDIDATES = [
  candidate("example_cert_uz_rss", "Example CERT (UZ)", "https://cert-uz.example/feed/", "rss", "cert", ["UZ"], "uz", "A"),
  candidate("example_regulator_html", "Example Regulator", "https://regulator-uz.example/news", "html", "regulator", ["UZ"], "uz", "A"),
  candidate("example_cert_kz_html", "Example CERT (KZ)", "https://cert-kz.example/news/", "html", "cert", ["KZ"], "ru", "B"),
  candidate("example_vendor_rss", "Example Vendor Research", "https://research.example/feed/", "rss", "vendor_research", [], null, "B"),
  candidate("example_news_rss", "Example Security News", "https://news.example/rss.xml", "rss", "news", [], null, "C"),
  candidate("example_media_kg_rss", "Example Media (KG)", "https://media-kg.example/rss/", "rss", "regional_media", ["KG"], null, "C"),
  candidate("example_aggregator", "Example Aggregator", "https://api.aggregator.example/v2/doc", "gdelt", "aggregator", ["UZ", "KZ", "KG", "TJ", "TM"], null, "C", "use FIPS TI/TX for TJ/TM"),
];
export const REGIONAL_SOURCES = [
  {
    key: "example_cert_tj_rss", name: "Example CERT (TJ)", connector: "rss", connector_available: false, enabled: false, status: "disabled",
    reliability: "A", interval_seconds: 3600, config: { url: "https://cert-tj.example/feed/" }, lawful_basis: "legitimate_interests",
    purpose: "Network and information security: regional threat intelligence from published sources", lia_ref: "LIA-SENTINEL-001",
    last_run_at: null, last_success_at: null, consecutive_failures: 0, last_run: null,
    profile: { source_type: "cert", country_focus: ["TJ"], language: "tg", publication_policy: "auto", legal_ref: "LIA-REG-EXAMPLE-01", approved_by: USERS[0].id, approved_at: iso(3 * D), source_family: "cert-tj.example", attribution: null, notes: null },
  },
];
// Stage 2 sources that feed the synthetic incidents below (enabled, connectors available).
const liveSource = (key, name, connector, reliability, config, source_type, country_focus, publication_policy, source_family) => ({
  key, name, connector, connector_available: true, enabled: true, status: "ok", reliability, interval_seconds: 3600, config,
  lawful_basis: "legitimate_interests", purpose: "Network and information security: regional threat intelligence from published sources",
  lia_ref: "LIA-SENTINEL-001", last_run_at: iso(40 * 60e3), last_success_at: iso(40 * 60e3), consecutive_failures: 0, last_run: null,
  profile: { source_type, country_focus, language: null, publication_policy, legal_ref: "LIA-REG-EXAMPLE-02", approved_by: USERS[0].id, approved_at: iso(20 * D), source_family, attribution: null, notes: null },
});
REGIONAL_SOURCES.push(
  liveSource("example_media_uz_html", "Example Media (UZ)", "html", "C", { url: "https://media-uz.example/news/" }, "regional_media", ["UZ"], "auto_labeled", "media-uz.example"),
  liveSource("example_news_central_rss", "Example Central Asia News", "rss", "C", { url: "https://news-ca.example/feed/" }, "news", ["UZ", "KZ", "KG", "TJ", "TM"], "auto_labeled", "news-ca.example"),
  liveSource("example_vendor_research_rss", "Example Threat Research", "rss", "B", { url: "https://research-lab.example/feed/" }, "vendor_research", [], "auto", "research-lab.example"),
  liveSource("example_leaksite_monitor", "Example Leak-Site Monitor", "ransomwarelive", "D", { countries: ["UZ", "KZ", "KG", "TJ", "TM"] }, "aggregator", ["UZ", "KZ", "KG", "TJ", "TM"], "review", "leakwatch.example"),
  // Stage 4: a public channel read through its web preview (placeholder username)
  liveSource("example_tg_channel", "Example Telegram Channel", "telegram_web", "E", { username: "example_channel" }, "telegram_channel", ["UZ"], "review", "telegram:example_channel"),
);
// GET /regional/telegram/status: no MTProto login in the mock (telegram_web needs none)
export const TELEGRAM_STATUS = {
  api_credentials_present: false, session_present: false, account_first_name: null, logged_in_at: null,
  last_flood_wait: null, login_command: "make telegram-login",
};
let termSeq = 0;
const term = (kind, value, country, weight, aliases = [], source_ref = null) => ({
  id: uuid(`regional-term-${++termSeq}`), kind, value, normalized: value.toLowerCase(), country, lang: null, script: /[Ѐ-ӿ]/.test(value) ? "cyrl" : "latn",
  weight, sector: null, aliases, enabled: true, source_ref, created_by: null, created_at: iso(10 * D), updated_at: iso(10 * D), seeded: true,
});
export const REGIONAL_TERMS = [
  term("country", "Uzbekistan", "UZ", 40, ["O'zbekiston", "Ўзбекистон"]),
  term("country", "Kazakhstan", "KZ", 40, ["Qazaqstan", "Қазақстан"]),
  term("country", "Kyrgyzstan", "KG", 40, ["Кыргызстан"]),
  term("country", "Tajikistan", "TJ", 40, ["Тоҷикистон"]),
  term("country", "Turkmenistan", "TM", 40, ["Türkmenistan"]),
  term("city", "Tashkent", "UZ", 40, ["Toshkent", "Ташкент"]),
  term("city", "Almaty", "KZ", 40, ["Алматы"]),
  term("city", "Bishkek", "KG", 40),
  term("city", "Dushanbe", "TJ", 40),
  term("city", "Ashgabat", "TM", 40),
  term("city", "Mary", "TM", 5),
  term("tld", ".uz", "UZ", 40),
  term("org", "Example Payments", "UZ", 5),
  term("actor", "Example Panda", null, 40, ["EXAMPLE-01"], "https://vendor.example/reports/example-panda"),
];
// Incidents: clustered reports with structured facts. Victims, actors and handles are invented; claimed victims
// are stored masked ("[ORG] ...") as the backend masker leaves them.
const ADMIRALTY = { A: 0.9, B: 0.75, C: 0.6, D: 0.4, E: 0.2, F: 0.3 };
const FAMILY = Object.fromEntries(REGIONAL_SOURCES.map((s) => [s.key, [s.profile.source_family, s.reliability]]));
const CONNECTOR_OF = Object.fromEntries(REGIONAL_SOURCES.map((s) => [s.key, s.connector]));
const reportUrl = (source_key, path, n) =>
  CONNECTOR_OF[source_key]?.startsWith("telegram") ? `https://t.me/example_channel/${100 + n}` : `https://${FAMILY[source_key][0]}/${path}`;
export const REGIONAL_LLM_DEFAULT_MODEL = "example-model:7b";
export const REGIONAL_LLM_MODELS = ["example-model:7b", "example-model:14b"];
export const REGIONAL_LLM_USAGE = { calls: 42, prompt_tokens: 51234, output_tokens: 8120, errors: 1, cache_hits: 9 };
const LLM = `llm:${REGIONAL_LLM_DEFAULT_MODEL}`;

const INCIDENT_SPECS = [
  {
    key: "phishing-uz", title: "Phishing wave imitates a payment service in Tashkent", category: "phishing_fraud", severity: "high", countries: ["UZ"],
    sectors: ["finance"], summary_source: "llm", review_status: "relevant", victim_disclosure: "named", hoursAgo: 3,
    summary_uz: "Toshkentda to'lov xizmatini taqlid qiluvchi fishing to'lqini qayd etildi. Foydalanuvchilardan karta ma'lumotlari so'ralmoqda.",
    iocs: [{ type: "domain", value: "pay-support.example.net" }, { type: "url", value: "https://pay-support.example.net/login" }],
    mentions: ["@example_support_bot"], reports: [["example_media_uz_html", "published", LLM, null], ["example_news_central_rss", "published", "rules", "llm_timeout"], ["example_tg_channel", "needs_review", "rules", "telegram_gate"]],
  },
  {
    key: "ransom-claim-kz", title: "Ransomware group claims data theft from a logistics company in Kazakhstan", category: "ransomware", severity: "critical", countries: ["KZ"],
    sectors: ["transport"], actors: ["Example Locker"], is_claim: true, victim_disclosure: "sector_only", claimed_victim: "[ORG] Example Logistics",
    summary_source: "template", hoursAgo: 6, summary_uz: "Ransomware guruhi Qozog'istondagi logistika kompaniyasidan ma'lumot o'g'irlanganini da'vo qilmoqda (tasdiqlanmagan).",
    mentions: ["examplelocker-blog"], reports: [["example_leaksite_monitor", "needs_review", "rules", "llm_disabled"]],
  },
  {
    key: "kev-ivanti", title: "CISA KEV: Ivanti Connect Secure stack-based buffer overflow (CVE-2025-0282)", category: "vulnerability", severity: "critical", countries: [],
    sectors: [], cves: ["CVE-2025-0282"], global_critical: true, summary_source: "template", hoursAgo: 9,
    summary_uz: "CISA KEV katalogiga Ivanti Connect Secure zaifligi qo'shildi; u faol ekspluatatsiya qilinmoqda. Yangilanishlarni zudlik bilan o'rnating.",
    reports: [],
  },
  {
    key: "defacement-kg", title: "Defacement of municipal sites in Bishkek", category: "defacement", severity: "medium", countries: ["KG"],
    sectors: ["government"], victim_disclosure: "named", claimed_victim: "Example Municipal Portal", summary_source: "llm", hoursAgo: 20,
    summary_uz: "Bishkekdagi shahar saytlari buzib kirilib, bosh sahifalari almashtirildi.", reports: [["example_news_central_rss", "published", LLM, null]],
  },
  {
    key: "apt-tj", title: "Espionage campaign targets diplomatic mail servers in Dushanbe", category: "apt_espionage", severity: "high", countries: ["TJ"],
    sectors: ["government"], actors: ["Example Panda"], cves: ["CVE-2024-3400", "CVE-2026-99999"], summary_source: "analyst", review_status: "relevant", hoursAgo: 30,
    summary_uz: "Dushanbedagi diplomatik pochta serverlariga qarshi josuslik kampaniyasi aniqlandi. Indikatorlar quyida keltirilgan.",
    iocs: [{ type: "ipv4", value: "198.18.0.10" }, { type: "domain", value: "update.example.net" }, { type: "sha256", value: "a".repeat(64) }],
    mentions: ["EXAMPLE-01"], reports: [["example_cert_tj_rss", "published", "rules", "llm_disabled"], ["example_vendor_research_rss", "published", LLM, null]],
  },
  {
    key: "ddos-tm", title: "DDoS attacks disrupt news portals in Turkmenistan", category: "ddos_hacktivism", severity: "medium", countries: ["TM"],
    sectors: ["media"], summary_source: "template", hoursAgo: 44, summary_uz: "Turkmanistondagi yangiliklar portallari DDoS hujumlari sababli ishlamay qoldi.",
    reports: [["example_news_central_rss", "needs_review", "rules", "llm_not_relevant"]],
  },
  {
    key: "leak-uz", title: "Database of an online shop offered for sale", category: "data_leak", severity: "low", countries: ["UZ"],
    sectors: ["retail"], is_claim: true, claimed_victim: "[ORG] Example Shop", review_status: "irrelevant", review_note: "Duplicate of an older leak; not regional.",
    summary_source: "template", hoursAgo: 60, summary_uz: "Onlayn do'kon ma'lumotlar bazasi sotuvga qo'yilgani haqida da'vo.",
    reports: [["example_leaksite_monitor", "rejected", "rules", "llm_disabled"]],
  },
  {
    key: "access-sale", title: "Initial access to a telecom operator offered on a forum", category: "access_sale", severity: "high", countries: ["KZ", "UZ"],
    sectors: ["telecom"], is_claim: true, claimed_victim: "[ORG] Example Telecom", summary_source: null, summary_uz: null, hoursAgo: 75,
    reports: [["example_leaksite_monitor", "needs_review", LLM, null]],
  },
  {
    key: "stealer-uz-kz", title: "Stealer malware spread through fake tax-form emails", category: "malware_campaign", severity: "medium", countries: ["UZ", "KZ"],
    sectors: ["government", "finance"], summary_source: "llm", hoursAgo: 96,
    summary_uz: "Soxta soliq shakllari ilova qilingan elektron xatlar orqali ma'lumot o'g'irlovchi zararli dastur tarqatilmoqda.",
    iocs: [{ type: "md5", value: "0123456789abcdef0123456789abcdef" }], reports: [["example_vendor_research_rss", "relevant", LLM, null]],
  },
];

const noisyOr = (ps) => Math.round((1 - ps.reduce((acc, p) => acc * (1 - p), 1)) * 1000) / 1000;
export const REGIONAL_INCIDENTS = [];
const incidentItems = [];
for (const spec of INCIDENT_SPECS) {
  const id = uuid(`regional-incident-${spec.key}`);
  const best = {};
  for (const [key] of spec.reports) {
    const [family, reliability] = FAMILY[key];
    const p = ADMIRALTY[reliability];
    if (!best[family] || p > best[family].p) best[family] = { family, source_key: key, reliability, p };
  }
  if (spec.global_critical) best.cisa_kev = { family: "cisa_kev", source_key: "cisa_kev", reliability: "A", p: ADMIRALTY.A };
  const breakdown = Object.values(best).sort((a, b) => b.p - a.p || a.family.localeCompare(b.family));
  const sourceKeys = new Set(spec.reports.map(([k]) => k));
  if (spec.global_critical) sourceKeys.add("cisa_kev");
  const reviewed = spec.review_status && spec.review_status !== "unreviewed";
  REGIONAL_INCIDENTS.push({
    id, title: spec.title, category: spec.category, severity: spec.severity, countries: spec.countries, sectors: spec.sectors ?? [], actors: spec.actors ?? [],
    cves: spec.cves ?? [], is_claim: !!spec.is_claim, global_critical: !!spec.global_critical, confidence: noisyOr(breakdown.map((e) => e.p)),
    source_count: sourceKeys.size, independent_source_count: breakdown.length, review_status: spec.review_status ?? "unreviewed",
    victim_disclosure: spec.victim_disclosure ?? "sector_only", summary_uz: spec.summary_uz, summary_source: spec.summary_source,
    first_seen_at: iso((spec.hoursAgo + 2 * spec.reports.length) * H), last_seen_at: iso(spec.hoursAgo * H),
    iocs: spec.iocs ?? [], mentions: spec.mentions ?? [], confidence_breakdown: breakdown, claimed_victim: spec.claimed_victim ?? null,
    review_note: spec.review_note ?? null, reviewed_by: reviewed ? USERS[1].id : null, reviewed_at: reviewed ? iso((spec.hoursAgo - 1) * H) : null,
  });
  spec.reports.forEach(([source_key, status, classifier, classify_note], n) => {
    const fetchedH = spec.hoursAgo + 2 * (spec.reports.length - n);
    incidentItems.push({
      id: uuid(`regional-item-${spec.key}-${n}`), source_key, title: spec.title,
      snippet: spec.is_claim ? "The group's post lists [ORG] as the victim and threatens to publish the data. Contact: [EMAIL]." : `Report on: ${spec.title.toLowerCase()}. Indicators such as 198.18.0.10 are listed in the advisory.`,
      canonical_url: reportUrl(source_key, `reports/${spec.key}-${n}`, n), language: CONNECTOR_OF[source_key]?.startsWith("telegram") ? null : "en", published_at: iso((fetchedH + 1) * H), fetched_at: iso(fetchedH * H),
      last_seen_at: iso(fetchedH * H), status, countries: spec.countries, category: spec.category, severity: spec.severity,
      contains_personal_data: !!spec.is_claim, redaction_counts: spec.is_claim ? { org: 1, email: 1 } : {}, incident_id: id, is_claim: !!spec.is_claim,
      classifier, classify_note, connector: CONNECTOR_OF[source_key], has_media: CONNECTOR_OF[source_key]?.startsWith("telegram") ?? false,
    });
  });
}

// Reports that did not join an incident: not yet processed ("new") or not about the region ("rejected").
const looseItems = Array.from({ length: 12 }, (_, i) => ({
  id: uuid(`regional-item-${i}`),
  source_key: ["example_cert_tj_rss", "example_news_central_rss", "example_media_uz_html"][i % 3],
  title: ["Weekly security digest", "Conference announcement: regional CERT meetup", "Advisory: patch the mail gateway (CVE-2024-3400)"][i % 3],
  snippet: i % 2 ? "Readers were asked to call [PHONE] to register for the event." : "The advisory lists indicators such as 198.18.0.10 and update.example.net.",
  canonical_url: `https://${FAMILY[["example_cert_tj_rss", "example_news_central_rss", "example_media_uz_html"][i % 3]][0]}/posts/${1000 + i}`,
  language: "en",
  published_at: iso(i * 7 * H + H),
  fetched_at: iso(i * 7 * H),
  last_seen_at: iso(i * 7 * H),
  status: i < 4 ? "new" : "rejected",
  countries: i % 3 === 2 ? [] : ["UZ"],
  category: null,
  severity: null,
  contains_personal_data: i % 2 === 1,
  redaction_counts: i % 2 ? { phone: 1 } : {},
  incident_id: null,
  is_claim: null,
  classifier: i < 4 ? null : "rules",
  classify_note: i < 4 ? null : "llm_not_relevant",
  connector: CONNECTOR_OF[["example_cert_tj_rss", "example_news_central_rss", "example_media_uz_html"][i % 3]],
  has_media: false,
}));
export const REGIONAL_ITEMS = [...incidentItems, ...looseItems];

// Stage 5 (image analysis): what the media worker derived from report images, keyed by item id. Image analysis is
// off in the mock settings, so these rows are history. Never an image, a URL or a path: kind, masked OCR text, the
// vision summary and the personal-data flag. The OCR text of a personal-data image is shown to reviewers only.
const mediaRow = (key, hoursAgo, fields) => ({
  sha256: createHash("sha256").update(`regional-media-${key}`).digest("hex"), mime: "image/png", width: 1280, height: 720,
  status: "done", note: null, image_kind: null, ocr_text: null, ocr_langs: null, contains_personal_data: false, description_uz: null,
  visible_domains: [], visible_orgs: [], visible_actors: [], vision_model: null, quarantined: false, stored_until: null,
  created_at: iso(hoursAgo * H), ...fields,
});
const OCR_LANGS = "rus+eng+uzb+uzb_cyrl+kaz+kir+tgk";
export const REGIONAL_MEDIA = {
  [uuid("regional-item-defacement-kg-0")]: [
    mediaRow("defacement", 20, {
      image_kind: "defacement", ocr_text: "HACKED BY EXAMPLE TEAM\nportal.example.kg", ocr_langs: OCR_LANGS, visible_domains: ["portal.example.kg"],
      visible_actors: ["Example Team"], description_uz: "Shahar portalining bosh sahifasi o'rniga xakerlar guruhining xabari qo'yilgan.",
      vision_model: REGIONAL_LLM_DEFAULT_MODEL, quarantined: true, stored_until: iso(-5 * D),
    }),
  ],
  [uuid("regional-item-phishing-uz-2")]: [
    mediaRow("passport-scan", 4, {
      mime: "image/jpeg", width: 1024, height: 768, note: "mrz", contains_personal_data: true, ocr_langs: OCR_LANGS,
      ocr_text: "PASSPORT [PASSPORT]\nP<UZB[NAME]<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
    }),
    mediaRow("phishing-page", 4, {
      image_kind: null, note: "telegram_gate", ocr_langs: OCR_LANGS, ocr_text: "Kartangizni tasdiqlang\npay-support.example.net\nKarta raqami: [CARD]",
      quarantined: true, stored_until: iso(-6 * D),
    }),
  ],
  [uuid("regional-item-phishing-uz-0")]: [mediaRow("bomb", 5, { width: null, height: null, status: "rejected", note: "decode_decompression_bomb" })],
};

// Stage 5: image analysis is off until an admin turns it on (PUT /regional/settings/media).
REGIONAL_SETTINGS.media = { enabled: false, vision_enabled: false };

// GET /regional/publications: the publication log (stage 3); publishing is off in the mock, so these are history
export const REGIONAL_PUBLICATIONS = [
  {
    id: uuid("pub-1"), incident_id: REGIONAL_INCIDENTS[0]?.id ?? null, channel_id: uuid("ch-telegram"), channel_name: "Telegram regional feed",
    kind: "post", status: "sent", decision: "auto", attempts: 1, next_attempt_at: null, sent_at: iso(2 * D), telegram_message_id: 101,
    reply_to_message_id: null, last_error: null, digest_date: null, incident_count: 1, created_at: iso(2 * D),
  },
  {
    id: uuid("pub-2"), incident_id: null, channel_id: uuid("ch-telegram"), channel_name: "Telegram regional feed",
    kind: "digest", status: "retrying", decision: null, attempts: 2, next_attempt_at: iso(-H), sent_at: null, telegram_message_id: null,
    reply_to_message_id: null, last_error: "TelegramApiError: Telegram sendMessage failed (429): Too Many Requests: retry after 30",
    digest_date: new Date(Date.now() - D).toISOString().slice(0, 10), incident_count: 3, created_at: iso(D),
  },
];
