import type { AlertEventType } from "@/lib/types";

const VULN = { cve_id: "CVE-2024-3400", cvss_score: 10.0, cvss_severity: "critical", kev: true, kev_ransomware: "Known", cwe_ids: ["CWE-77"], vendors: ["paloaltonetworks"], products: ["pan-os"] };
const IOC = { ioc_id: "00000000-0000-4000-8000-000000000001", type: "ipv4", value: "198.51.100.77", confidence: 85, sources: ["threatfox"], tags: ["c2"], threat_types: ["botnet_cc"], malware_families: ["QakBot"], tlp: "clear", attack_techniques: ["T1071.001"] };

/** Example payloads per event type (docs/API.md "Domain events"), used to prefill the rule test panel. */
export const SAMPLE_PAYLOADS: Record<AlertEventType, Record<string, unknown>> = {
  "ioc.created": IOC,
  "ioc.asset_match": { ...IOC },
  "vuln.created": VULN,
  "vuln.kev_added": { ...VULN, kev_date_added: "2024-04-12", kev_due_date: "2024-04-19", kev_name: "Palo Alto Networks PAN-OS Command Injection Vulnerability" },
  "vuln.asset_match": { ...VULN, match_type: "cpe" },
  "exposure.detected": { exposure_id: "00000000-0000-4000-8000-000000000002", breach_name: "StealerLogsJan2026", data_classes: ["Email addresses", "Passwords"], is_sensitive: false, is_verified: true, is_stealer_log: true, breach_added_days_ago: 3, email_masked: "j***@example.com", risk_score: 85, severity: "high" },
  "feed.failed": { source_key: "otx", run_id: "00000000-0000-4000-8000-000000000003", consecutive_failures: 3, error: "HTTP 503 from upstream" },
};

export const ASSET_EVENTS: AlertEventType[] = ["ioc.asset_match", "vuln.asset_match", "exposure.detected"];
