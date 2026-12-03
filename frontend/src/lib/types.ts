/**
 * Types for every schema in docs/API.md, refined against the real pydantic models in backend/app
 * (see the report for the ambiguities resolved).
 */
import type { Severity } from "./severity";

export type { Severity };
export type Uuid = string;
export type IsoDateTime = string;
export type IsoDate = string;

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

// ---------- shared enums ----------
export const ALERT_STATUSES = ["new", "acknowledged", "in_progress", "resolved", "false_positive", "suppressed"] as const;
export type AlertStatus = (typeof ALERT_STATUSES)[number];
export const ALERT_EVENT_TYPES = [
  "ioc.created",
  "ioc.asset_match",
  "vuln.created",
  "vuln.kev_added",
  "vuln.asset_match",
  "exposure.detected",
  "feed.failed",
] as const;
export type AlertEventType = (typeof ALERT_EVENT_TYPES)[number];
export const CHANNEL_TYPES = ["slack", "email", "webhook", "syslog_cef", "splunk_hec", "telegram"] as const;
export type ChannelType = (typeof CHANNEL_TYPES)[number];
export type NotificationStatus = "pending" | "sent" | "retrying" | "failed" | "dead";
export const REPORT_TYPES = ["executive_summary", "alert_digest", "ioc_digest", "kev_exposure", "breach_exposure"] as const;
export type ReportType = (typeof REPORT_TYPES)[number];
export const REPORT_FORMATS = ["pdf", "csv"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];
export type ReportStatus = "pending" | "done" | "failed";
export const ASSET_TYPES = ["domain", "hostname", "ipv4", "ipv6", "cidr", "application", "brand"] as const;
export type AssetType = (typeof ASSET_TYPES)[number];
export const NETWORK_ASSET_TYPES: readonly AssetType[] = ["domain", "hostname", "ipv4", "ipv6", "cidr"];
export const VERIFICATION_METHODS = ["dns_txt", "hibp_verified", "ipam_import", "registrar_record", "manual_approval"] as const;
export type VerificationMethod = (typeof VERIFICATION_METHODS)[number];
export const ENVIRONMENTS = ["prod", "staging", "dev", "corp"] as const;
export type Environment = (typeof ENVIRONMENTS)[number];
export const INTEGRATION_KINDS = [
  "nvd",
  "abusech",
  "otx",
  "misp",
  "hibp",
  "keycloak_admin",
  "entra",
  "okta",
  "reset_webhook",
  "twilio",
  "shodan",
  "censys",
  "ransomwarelive",
] as const;
export type IntegrationKind = (typeof INTEGRATION_KINDS)[number];
export const LAWFUL_BASES = [
  "consent",
  "contract",
  "legal_obligation",
  "vital_interests",
  "public_task",
  "legitimate_interests",
] as const;
export type LawfulBasis = (typeof LAWFUL_BASES)[number];
export type CheckType =
  | "feed_ingest"
  | "hibp_domain_search"
  | "manual_lookup"
  | "asm_scan"
  | "brand_scan"
  | "leak_watch"
  | "identity_risk_check"
  | "report_generation";
export type SubjectType = "feed_source" | "asset" | "identifier_hmac" | "report";
export type ProcessingOutcome = "running" | "success" | "partial" | "failed";
export const DATA_CLASSES = [
  "iocs_expired",
  "feed_runs",
  "exposures_closed",
  "alerts_closed",
  "notifications",
  "reports",
  "processing_records",
  "audit_log",
  "event_outbox",
] as const;
export type DataClass = (typeof DATA_CLASSES)[number];
export type RetentionAction = "delete" | "anonymize";
export type AuditActorType = "user" | "service" | "system";
export type AuditOutcome = "success" | "denied" | "error";
export const FEED_KEYS = ["nvd", "cisa_kev", "urlhaus", "malwarebazaar", "threatfox", "otx", "misp"] as const;
export type FeedKey = (typeof FEED_KEYS)[number];
export const TLPS = ["clear", "green", "amber", "amber+strict", "red"] as const;
export type Tlp = (typeof TLPS)[number];
export const IOC_TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"] as const;
export type IocType = (typeof IOC_TYPES)[number];
export const IOC_STATUSES = ["active", "expired", "allowlisted", "false_positive"] as const;
export type IocStatus = (typeof IOC_STATUSES)[number];
export type FeedRunStatus = "running" | "success" | "partial" | "failed";
export type FeedRunTrigger = "schedule" | "manual";
export const ALLOWLIST_TYPES = ["ipv4", "ipv6", "cidr", "domain", "domain_suffix", "url", "url_prefix", "md5", "sha1", "sha256"] as const;
export type AllowlistType = (typeof ALLOWLIST_TYPES)[number];
export type MatchType = "cpe" | "vendor_product" | "manual";
export const MATCH_STATUSES = ["open", "mitigated", "accepted_risk", "false_positive"] as const;
export type MatchStatus = (typeof MATCH_STATUSES)[number];
export const CVSS_SEVERITIES = ["critical", "high", "medium", "low", "none"] as const;
export type CvssSeverity = (typeof CVSS_SEVERITIES)[number];
export const RELIABILITIES = ["A", "B", "C", "D", "E", "F"] as const;
export type Reliability = (typeof RELIABILITIES)[number];
export type FeedStatus = "ok" | "failing" | "disabled" | "missing_key" | "never_run";
export const EXPOSURE_STATUSES = [
  "new",
  "triaged",
  "reset_requested",
  "reset_completed",
  "closed",
  "false_positive",
  "accepted_risk",
] as const;
export type ExposureStatus = (typeof EXPOSURE_STATUSES)[number];
export const RESET_PROVIDERS = ["keycloak", "webhook", "manual"] as const;
export type ResetProvider = (typeof RESET_PROVIDERS)[number];

// ---------- assets ----------
export interface Software {
  id: Uuid;
  vendor: string;
  product: string;
  version: string;
  cpe23: string | null;
}
export interface Asset {
  id: Uuid;
  type: AssetType;
  value: string;
  display_name: string | null;
  owner_team: string | null;
  criticality: number;
  environment: Environment;
  internet_facing: boolean;
  tags: string[];
  verified: boolean;
  verified_at: IsoDateTime | null;
  verification_method: VerificationMethod | null;
  monitor_hibp: boolean;
  monitor_asm: boolean;
  monitor_brand: boolean;
  software: Software[];
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
}
export interface AssetCreate {
  type: AssetType;
  value: string;
  display_name?: string | null;
  owner_team?: string | null;
  criticality?: number;
  environment?: Environment;
  internet_facing?: boolean;
  tags?: string[];
}
export type AssetUpdate = Partial<
  Pick<Asset, "display_name" | "owner_team" | "criticality" | "environment" | "internet_facing" | "tags" | "monitor_hibp" | "monitor_asm" | "monitor_brand">
>;
export interface SoftwareIn {
  vendor: string;
  product: string;
  version?: string;
  cpe23?: string | null;
}

// ---------- integrations / governance ----------
export interface Integration {
  id: Uuid;
  kind: IntegrationKind;
  name: string;
  config: Record<string, unknown>;
  enabled: boolean;
  has_secret: boolean;
  secret_fingerprint: string | null;
  secret_updated_at: IsoDateTime | null;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
}
export interface IntegrationUpsert {
  kind: IntegrationKind;
  config?: Record<string, unknown> | null;
  secret?: string | null;
  clear_secret?: boolean;
  enabled?: boolean | null;
}
export interface AuditEntry {
  id: number;
  ts: IsoDateTime;
  actor_type: AuditActorType;
  actor_id: string | null;
  actor_display: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  outcome: AuditOutcome;
  ip: string | null;
  user_agent: string | null;
  request_id: string | null;
  details: Record<string, unknown>;
  hash: string;
  prev_hash: string;
}
export interface AuditVerify {
  ok: boolean;
  checked: number;
  first_broken_id: number | null;
  head_id: number;
  head_hash: string;
  reason: string | null;
}
export interface ProcessingRecord {
  id: Uuid;
  check_type: CheckType;
  subject_type: SubjectType;
  subject_ref: string;
  lawful_basis: LawfulBasis;
  purpose: string;
  lia_ref: string | null;
  consent_ref: string | null;
  performed_by: string | null;
  performed_by_system: string | null;
  started_at: IsoDateTime;
  finished_at: IsoDateTime | null;
  outcome: ProcessingOutcome;
  result_summary: Record<string, number | boolean | string | null>;
  retention_until: IsoDateTime;
}
export interface RetentionPolicy {
  data_class: DataClass;
  retention_days: number;
  action: RetentionAction;
  legal_hold: boolean;
  updated_at: IsoDateTime;
  updated_by: string | null;
}
export interface RetentionUpdate {
  retention_days: number;
  legal_hold?: boolean | null;
  action?: RetentionAction | null;
}
export interface User {
  id: Uuid;
  display_name: string | null;
  email: string | null;
  roles: string[];
  last_login_at: IsoDateTime | null;
}

// ---------- intel ----------
export interface IocSummary {
  id: Uuid;
  type: IocType;
  value: string;
  status: IocStatus;
  confidence: number;
  tlp: Tlp;
  first_seen: IsoDateTime;
  last_seen: IsoDateTime;
  expires_at: IsoDateTime;
  sources: FeedKey[];
  source_count: number;
  tags: string[];
  threat_types: string[];
  malware_families: string[];
  attack_techniques: string[];
}
export interface Sighting {
  source: FeedKey;
  source_name: string;
  source_ref: string | null;
  first_seen: IsoDateTime;
  last_seen: IsoDateTime;
  times_seen: number;
  source_confidence: number;
  context: Record<string, unknown>;
}
export interface IocDetail extends IocSummary {
  base_confidence: number;
  ttl_seconds: number;
  attributes: Record<string, unknown>;
  stix: Record<string, unknown>;
  sightings: Sighting[];
}
export interface IocStats {
  active: number;
  new_24h: number;
  by_type: Partial<Record<IocType, number>>;
  by_source: Partial<Record<FeedKey, number>>;
}
export interface AllowlistEntry {
  id: Uuid;
  type: AllowlistType;
  value: string;
  reason: string;
  created_by: string | null;
  expires_at: IsoDateTime | null;
  created_at: IsoDateTime;
}
export interface VulnSummary {
  cve_id: string;
  description: string | null;
  cvss_score: number | null;
  cvss_severity: CvssSeverity | null;
  cvss_version: string | null;
  kev: boolean;
  kev_date_added: IsoDate | null;
  kev_due_date: IsoDate | null;
  kev_ransomware: string | null;
  published: IsoDateTime | null;
  last_modified: IsoDateTime | null;
  open_matches: number;
}
export interface VulnMatch {
  id: Uuid;
  asset_id: Uuid;
  asset_value: string;
  asset_type: AssetType;
  criticality: number;
  match_type: MatchType;
  matched_on: string | null;
  status: MatchStatus;
  first_matched_at: IsoDateTime;
}
export interface VulnDetail extends VulnSummary {
  cvss_vector: string | null;
  cwe_ids: string[];
  cpe_criteria: Record<string, unknown>[];
  reference_urls: string[];
  kev_required_action: string | null;
  kev_vendor: string | null;
  kev_product: string | null;
  kev_name: string | null;
  matches: VulnMatch[];
}
export interface VulnStats {
  kev_total: number;
  kev_added_7d: number;
  open_matches: number;
  critical_open_matches: number;
}
export interface FeedRun {
  id: Uuid;
  trigger: FeedRunTrigger;
  status: FeedRunStatus;
  started_at: IsoDateTime;
  finished_at: IsoDateTime | null;
  fetched: number;
  created: number;
  updated: number;
  rejected: number;
  allowlisted: number;
  error: string | null;
}
export interface Feed {
  key: FeedKey;
  name: string;
  enabled: boolean;
  reliability: Reliability;
  default_confidence: number;
  interval_seconds: number;
  requires_key: boolean;
  has_key: boolean;
  default_tlp: Tlp;
  last_run_at: IsoDateTime | null;
  last_success_at: IsoDateTime | null;
  consecutive_failures: number;
  status: FeedStatus;
  last_run: FeedRun | null;
}
export interface FeedUpdate {
  enabled?: boolean | null;
  interval_seconds?: number | null;
  reliability?: Reliability | null;
  default_confidence?: number | null;
  default_tlp?: Tlp | null;
}
export interface AttackTechnique {
  id: string;
  name: string;
  tactics: string[];
  is_subtechnique: boolean;
  url: string | null;
}

// ---------- exposures ----------
export interface Breach {
  name: string;
  title: string;
  domain: string | null;
  breach_date: IsoDate | null;
  added_date: IsoDateTime | null;
  pwn_count: number;
  data_classes: string[];
  is_verified: boolean;
  is_sensitive: boolean;
  is_stealer_log: boolean;
  /** Sanitized HTML (nh3 allowlist, server-side). */
  description: string | null;
}
export interface Exposure {
  id: Uuid;
  email: string;
  email_masked: string;
  asset: { id: Uuid; value: string };
  breach: Breach;
  status: ExposureStatus;
  severity: Severity;
  risk_score: number;
  first_detected_at: IsoDateTime;
  assignee_id: Uuid | null;
  reset_provider: ResetProvider | null;
  reset_ref: string | null;
  reset_requested_at: IsoDateTime | null;
  reset_completed_at: IsoDateTime | null;
  accepted_until: IsoDateTime | null;
  closed_at: IsoDateTime | null;
}
export interface TimelineEntry {
  ts: IsoDateTime;
  action: string;
  actor_display: string | null;
  outcome: AuditOutcome;
  details: Record<string, unknown>;
}
export type ScoreBreakdown = Record<string, unknown>;
export interface ExposureDetail extends Exposure {
  score_breakdown: ScoreBreakdown;
  timeline: TimelineEntry[];
}
export interface ExposureStats {
  open: number;
  new_7d: number;
  by_status: Record<ExposureStatus, number>;
  by_severity: Record<Severity, number>;
  top_breaches: { name: string; title: string; count: number }[];
}
export interface MonitoredDomain {
  asset_id: Uuid;
  domain: string;
  verified: boolean;
  monitor_hibp: boolean;
  last_checked_at: IsoDateTime | null;
  last_outcome: ProcessingOutcome | null;
  open_exposures: number;
}
export interface ExposureCheckRequest {
  asset_id: Uuid;
  lawful_basis: LawfulBasis;
  purpose: string;
  lia_ref?: string | null;
  consent_ref?: string | null;
}
export interface BulkResetResult {
  requested: Uuid[];
  failed: { id: Uuid; error: string }[];
}

// ---------- alerts ----------
export interface AlertSummary {
  id: Uuid;
  title: string;
  severity: Severity;
  risk_score: number;
  status: AlertStatus;
  event_type: AlertEventType;
  rule: { id: Uuid; name: string } | null;
  asset: { id: Uuid; value: string; criticality: number | null } | null;
  attack_techniques: string[];
  tags: string[];
  occurrences: number;
  first_seen_at: IsoDateTime;
  last_seen_at: IsoDateTime;
  assignee: { id: Uuid; display_name: string | null } | null;
  created_at: IsoDateTime;
}
export interface AlertNotification {
  channel_id: Uuid;
  channel_name: string;
  channel_type: ChannelType;
  status: NotificationStatus;
  attempts: number;
  sent_at: IsoDateTime | null;
  last_error: string | null;
}
export interface AlertDetail extends AlertSummary {
  summary: string | null;
  score_breakdown: ScoreBreakdown;
  cvss_score: number | null;
  entity_type: "vulnerability" | "ioc" | "exposure" | "feed_run";
  entity_id: string;
  evidence: Record<string, unknown>;
  notifications: AlertNotification[];
  timeline: TimelineEntry[];
}
export interface AlertStats {
  open_by_severity: Record<Severity, number>;
  new_24h: number;
  by_status: Record<AlertStatus, number>;
  top_techniques: { id: string; name: string | null; count: number }[];
}

// ---------- rules ----------
export const OPERATORS = ["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains", "starts_with", "exists"] as const;
export type Operator = (typeof OPERATORS)[number];
export type FieldType = "number" | "string" | "boolean" | "string_list" | "enum";
export type LeafCondition = { field: string; op: Operator; value?: unknown };
export type Condition =
  | Record<string, never>
  | { all: Condition[] }
  | { any: Condition[] }
  | { not: Condition }
  | LeafCondition;
export interface RuleField {
  name: string;
  type: FieldType;
  label: string;
  enum?: string[];
}
export interface RuleSchema {
  event_types: { id: AlertEventType; label: string }[];
  fields: Record<string, RuleField[]>;
  operators: Record<FieldType, Operator[]>;
}
export interface RuleIn {
  name: string;
  description?: string | null;
  enabled: boolean;
  event_type: AlertEventType;
  conditions: Condition;
  severity_floor?: Severity | null;
  severity_override?: Severity | null;
  attack_techniques: string[];
  channel_ids: Uuid[];
  dedup_window_seconds: number;
}
export interface Rule extends RuleIn {
  id: Uuid;
  description: string | null;
  severity_floor: Severity | null;
  severity_override: Severity | null;
  version: number;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
}
export interface RuleTestIn {
  rule: RuleIn;
  event: { event_type: AlertEventType; payload?: Record<string, unknown>; asset_id?: Uuid | null };
}
export interface RuleTestOut {
  matched: boolean;
  risk_score: number;
  severity: Severity;
  reasons: string[];
}

// ---------- channels / reports ----------
export interface Channel {
  id: Uuid;
  type: ChannelType;
  name: string;
  enabled: boolean;
  min_severity: Severity;
  config: Record<string, unknown>;
  has_secret: boolean;
  secret_fingerprint: string | null;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
}
export interface ChannelIn {
  type?: ChannelType;
  name: string;
  enabled?: boolean;
  min_severity?: Severity;
  config?: Record<string, unknown>;
  secret?: string | null;
}
export interface ReportFilters {
  attach?: boolean;
  min_severity?: Severity | null;
  period_days?: number | null;
}
export interface ReportDefinitionIn {
  name: string;
  report_type: ReportType;
  format: ReportFormat;
  schedule_cron?: string | null;
  timezone?: string;
  filters?: ReportFilters;
  recipient_channel_ids?: Uuid[];
  enabled?: boolean;
}
export interface ReportDefinition {
  id: Uuid;
  name: string;
  report_type: ReportType;
  format: ReportFormat;
  schedule_cron: string | null;
  timezone: string;
  filters: ReportFilters & { attach: boolean };
  recipient_channel_ids: Uuid[];
  enabled: boolean;
  last_run_at: IsoDateTime | null;
  next_run_at: IsoDateTime | null;
  created_by: string | null;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
}
export interface Report {
  id: Uuid;
  definition_id: Uuid | null;
  report_type: ReportType;
  format: ReportFormat;
  status: ReportStatus;
  size_bytes: number | null;
  sha256: string | null;
  period_start: IsoDateTime | null;
  period_end: IsoDateTime | null;
  created_at: IsoDateTime;
  expires_at: IsoDateTime;
  error: string | null;
}

// ---------- dashboard / stream ----------
export interface DashboardSummary {
  alerts: { open_by_severity: Record<Severity, number>; new_24h: number };
  iocs: { active: number; new_24h: number; by_type: Record<IocType, number> };
  vulns: VulnStats;
  exposures: { open: number; new_7d: number };
  feeds: { key: FeedKey; name: string; status: FeedStatus; last_success_at: IsoDateTime | null }[];
  generated_at: IsoDateTime;
}
export type TimeseriesMetric = "alerts" | "iocs" | "exposures" | "kev";
export interface Timeseries {
  metric: TimeseriesMetric;
  days: number;
  points: { date: IsoDate; total: number; breakdown: Record<string, number> }[];
}
export interface FeedRunFinishedEvent {
  source_key: FeedKey;
  status: "success" | "partial" | "failed";
  created: number;
  updated: number;
}
export interface ExposureDetectedEvent {
  id: Uuid;
  severity: Severity;
}
export interface StreamEventMap {
  "alert.created": AlertSummary;
  "alert.updated": AlertSummary;
  "feed.run_finished": FeedRunFinishedEvent;
  "exposure.detected": ExposureDetectedEvent;
}
export type StreamEventType = keyof StreamEventMap;

// ---------- regional threat feed (Module 8, Central Asia) ----------
export const REGIONAL_COUNTRIES = ["UZ", "KZ", "KG", "TJ", "TM"] as const;
export type RegionalCountry = (typeof REGIONAL_COUNTRIES)[number];
export const REGIONAL_CONNECTORS = ["rss", "html", "gdelt", "ransomwarelive", "telegram_web", "telegram_mtproto", "onion"] as const;
export type RegionalConnector = (typeof REGIONAL_CONNECTORS)[number];
export const REGIONAL_SOURCE_TYPES = ["cert", "regulator", "vendor_research", "news", "regional_media", "aggregator", "telegram_channel", "onion_site"] as const;
export type RegionalSourceType = (typeof REGIONAL_SOURCE_TYPES)[number];
export const PUBLICATION_POLICIES = ["auto", "auto_labeled", "review", "never"] as const;
export type PublicationPolicy = (typeof PUBLICATION_POLICIES)[number];
export const CANDIDATE_STATUSES = ["proposed", "approved", "rejected"] as const;
export type CandidateStatus = (typeof CANDIDATE_STATUSES)[number];
export const TERM_KINDS = ["country", "city", "tld", "org", "actor", "campaign", "keyword"] as const;
export type TermKind = (typeof TERM_KINDS)[number];
export const REGIONAL_ITEM_STATUSES = ["new", "relevant", "needs_review", "published", "rejected"] as const;
export type RegionalItemStatus = (typeof REGIONAL_ITEM_STATUSES)[number];
export const REGIONAL_CATEGORIES = [
  "ransomware",
  "data_leak",
  "phishing_fraud",
  "ddos_hacktivism",
  "defacement",
  "apt_espionage",
  "malware_campaign",
  "vulnerability",
  "access_sale",
  "other",
] as const;
export type RegionalCategory = (typeof REGIONAL_CATEGORIES)[number];
export const REGIONAL_REVIEW_STATUSES = ["unreviewed", "relevant", "irrelevant"] as const;
export type RegionalReviewStatus = (typeof REGIONAL_REVIEW_STATUSES)[number];
export const REGIONAL_REVIEW_ACTIONS = ["relevant", "irrelevant"] as const;
export type RegionalReviewAction = (typeof REGIONAL_REVIEW_ACTIONS)[number];
export type VictimDisclosure = "named" | "sector_only";
/** Who wrote summary_uz: the local LLM, the deterministic template or an analyst. */
export type SummarySource = "llm" | "template" | "analyst";
export const REGIONAL_LLM_PROVIDERS = ["ollama"] as const;
export type RegionalLlmProvider = (typeof REGIONAL_LLM_PROVIDERS)[number];

export interface RegionalSourceProfile {
  source_type: RegionalSourceType;
  country_focus: RegionalCountry[];
  language: string | null;
  publication_policy: PublicationPolicy;
  legal_ref: string;
  approved_by: Uuid;
  approved_at: IsoDateTime;
  source_family: string;
  attribution: string | null;
  notes: string | null;
}
/** GET /regional/sources (a regional feed source joined with its registry profile) */
export type SourceConnection = "online" | "offline" | "checking" | "unknown" | "paused";
export interface RegionalSource {
  key: string;
  name: string;
  connector: RegionalConnector;
  connector_available: boolean;
  enabled: boolean;
  status: FeedStatus;
  reliability: Reliability;
  interval_seconds: number;
  config: Record<string, unknown>;
  lawful_basis: string;
  purpose: string;
  lia_ref: string | null;
  last_run_at: IsoDateTime | null;
  last_success_at: IsoDateTime | null;
  consecutive_failures: number;
  profile: RegionalSourceProfile | null;
  last_run: FeedRun | null;
  /** Could the platform reach the source on its latest run (paused: the source is disabled). */
  connection: SourceConnection;
  /** The latest run's error while the source is offline. */
  connection_error: string | null;
  /** Soft warnings of an enable request: an onion source whose group an enabled ransomware.live source reports. */
  warnings?: string[];
}
export interface RegionalSourceCreate {
  key: string;
  name: string;
  connector: RegionalConnector;
  config: Record<string, unknown>;
  reliability: Reliability;
  source_type: RegionalSourceType;
  legal_ref: string;
  country_focus: RegionalCountry[];
  language?: string | null;
  publication_policy?: PublicationPolicy | null;
  interval_seconds?: number;
  lia_ref?: string | null;
  notes?: string | null;
}
export interface RegionalCandidate {
  id: Uuid;
  key: string;
  name: string;
  url: string;
  connector: RegionalConnector;
  source_type: RegionalSourceType;
  country_focus: RegionalCountry[];
  language: string | null;
  suggested_reliability: Reliability;
  evidence_url: string | null;
  rationale: string | null;
  status: CandidateStatus;
  decided_by: Uuid | null;
  decided_at: IsoDateTime | null;
  decision_note: string | null;
  source_key: string | null;
}
export interface CandidateApprove {
  legal_ref: string;
  reliability?: Reliability;
  publication_policy?: PublicationPolicy;
  key?: string;
}
export interface DictionaryTerm {
  id: Uuid;
  kind: TermKind;
  value: string;
  normalized: string;
  country: RegionalCountry | null;
  lang: string | null;
  script: "latn" | "cyrl" | null;
  weight: number;
  sector: string | null;
  aliases: string[];
  enabled: boolean;
  source_ref: string | null;
  created_by: Uuid | null;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
  seeded: boolean;
}
export interface DictionaryTermInput {
  kind: TermKind;
  value: string;
  country: RegionalCountry | null;
  weight: number;
  aliases: string[];
  enabled: boolean;
  source_ref: string | null;
  sector?: string | null;
  lang?: string | null;
}
export interface DictionaryMatch {
  kind: TermKind;
  term_id: Uuid;
  value: string;
  country: RegionalCountry | null;
  weight: number;
  span: [number, number];
  matched: string;
}
/** POST /regional/dictionary/test; scores["*"] holds region-wide terms (actors, campaigns) */
export interface DictionaryTestResult {
  matches: DictionaryMatch[];
  scores: Record<string, number>;
  threshold: number;
  relevant: boolean;
}
/** GET /regional/items: masked fields only */
export interface RegionalItem {
  id: Uuid;
  source_key: string;
  title: string;
  snippet: string;
  canonical_url: string | null;
  language: string | null;
  published_at: IsoDateTime | null;
  fetched_at: IsoDateTime;
  last_seen_at: IsoDateTime;
  status: RegionalItemStatus;
  countries: RegionalCountry[];
  category: string | null;
  severity: Severity | null;
  contains_personal_data: boolean;
  redaction_counts: Record<string, number>;
  incident_id: Uuid | null;
  is_claim: boolean | null;
  /** "rules" or "llm:<model>" */
  classifier: string | null;
  /** Reason code when the LLM was not used (llm_disabled, llm_timeout, telegram_gate, ...). */
  classify_note: string | null;
  /** The source's connector; Telegram items link to https://t.me/<channel>/<id> (canonical_url). */
  connector: RegionalConnector;
  /** Telegram posts: the post had attachments (files are never downloaded; photos only by image analysis). */
  has_media: boolean;
  /** Images of this report analysed by the media worker (stage 5); GET /regional/items/{id} lists them. */
  media_count: number;
}
export const MEDIA_STATUSES = ["queued", "processing", "done", "rejected", "failed"] as const;
export type MediaStatus = (typeof MEDIA_STATUSES)[number];
export const IMAGE_KINDS = ["screenshot_leak_claim", "defacement", "phishing_page", "document", "chart", "other"] as const;
export type ImageKind = (typeof IMAGE_KINDS)[number];
/**
 * What was derived from one image attached to a report (stage 5). The image itself is never served: no URL, no
 * path, no bytes. `ocr_text` is masked; for an image that showed personal data it is null unless the caller has
 * regional:review.
 */
export interface RegionalMedia {
  sha256: string;
  mime: string;
  width: number | null;
  height: number | null;
  status: MediaStatus;
  /** Reason code: decode_decompression_bomb, ocr_timeout, mrz, telegram_gate, ... */
  note: string | null;
  image_kind: ImageKind | null;
  ocr_text: string | null;
  ocr_langs: string | null;
  contains_personal_data: boolean;
  /** Validated vision summary (Uzbek, Latin script), at most 300 characters. */
  description_uz: string | null;
  visible_domains: string[];
  visible_orgs: string[];
  visible_actors: string[];
  vision_model: string | null;
  /** A metadata-free copy is still in the media worker's quarantine, deleted at stored_until (7 days at most). */
  quarantined: boolean;
  stored_until: IsoDateTime | null;
  created_at: IsoDateTime;
}
/** GET /regional/items/{id} */
export interface RegionalItemDetail extends RegionalItem {
  media: RegionalMedia[];
}
/** GET /regional/incidents: an incident in the analyst feed (masked title, structured facts, confidence 0..1). */
export interface RegionalIncident {
  id: Uuid;
  title: string;
  category: RegionalCategory;
  severity: Severity;
  /** Empty for global-critical (KEV) incidents that name no country. */
  countries: RegionalCountry[];
  sectors: string[];
  actors: string[];
  cves: string[];
  is_claim: boolean;
  global_critical: boolean;
  confidence: number;
  source_count: number;
  independent_source_count: number;
  review_status: RegionalReviewStatus;
  victim_disclosure: VictimDisclosure;
  /** Uzbek (Latin) summary */
  summary_uz: string | null;
  summary_source: SummarySource | null;
  first_seen_at: IsoDateTime;
  last_seen_at: IsoDateTime;
  /** At least one report comes from a Telegram connector. */
  telegram: boolean;
  /** At least one report comes from an onion leak-site listing (stage 6): never published, never sent to an LLM. */
  onion?: boolean;
}
/** One report of an incident (masked fields only). */
export interface RegionalIncidentItem {
  id: Uuid;
  source_key: string;
  title: string;
  snippet: string;
  canonical_url: string | null;
  language: string | null;
  published_at: IsoDateTime | null;
  fetched_at: IsoDateTime;
  status: RegionalItemStatus;
  countries: RegionalCountry[];
  category: string | null;
  severity: Severity | null;
  is_claim: boolean | null;
  classifier: string | null;
  contains_personal_data: boolean;
  connector: RegionalConnector;
  has_media: boolean;
  /** Derived fields of the report's analysed images (stage 5). */
  media: RegionalMedia[];
}
export interface RegionalIncidentSource {
  key: string;
  name: string;
  connector: RegionalConnector;
  reliability: string;
  source_type: RegionalSourceType | null;
  source_family: string | null;
  publication_policy: PublicationPolicy | null;
}
/** The best source of one independent source family behind the confidence score; p is its probability (0..1). */
export interface ConfidenceEvidence {
  family: string;
  source_key: string;
  reliability: string;
  p: number;
}
export interface RegionalCveLink {
  cve_id: string;
  /** false: the CVE is not in the local NVD catalogue (yet) */
  known: boolean;
  kev: boolean;
}
/** GET /regional/incidents/{id} and POST /regional/incidents/{id}/review */
export interface RegionalIncidentDetail extends RegionalIncident {
  iocs: { type: string; value: string }[];
  /** Names and handles mentioned in the reports: context only, never indicators. */
  mentions: string[];
  confidence_breakdown: ConfidenceEvidence[];
  cve_links: RegionalCveLink[];
  /** Already masked; null unless the caller has regional:review or the disclosure is "named". */
  claimed_victim: string | null;
  review_note: string | null;
  reviewed_by: Uuid | null;
  reviewed_at: IsoDateTime | null;
  items: RegionalIncidentItem[];
  sources: RegionalIncidentSource[];
}
export interface RegionalIncidentReview {
  action: RegionalReviewAction;
  /** 1-500 characters after trimming; omitted when empty */
  note?: string;
}
/** GET /regional/llm/status (regional:configure) */
export interface RegionalLlmStatus {
  enabled: boolean;
  provider: string;
  model: string;
  configured: boolean;
  reachable: boolean;
  model_present: boolean;
  version: string | null;
  /** not_configured, unreachable, model_missing, ... */
  error: string | null;
  today: { calls: number; prompt_tokens: number; output_tokens: number; errors: number; cache_hits: number };
  max_daily_calls: number;
  cap_reached: boolean;
  telegram_content_allowed: boolean;
}
/** GET /regional/telegram/status (regional:configure): never the phone, the api_hash, the session or a code. */
export interface RegionalTelegramStatus {
  api_credentials_present: boolean;
  session_present: boolean;
  account_first_name: string | null;
  logged_in_at: IsoDateTime | null;
  last_flood_wait: { seconds: number; at: IsoDateTime; source_key: string | null } | null;
  web_sources_enabled: number;
  mtproto_sources_enabled: number;
  login_command: string;
}
export interface RegionalThresholds {
  immediate_min_severity: Severity;
  region_min_score: number;
  /** Items scoring between this and region_min_score go to the classifier as borderline (<= region_min_score). */
  region_borderline_score: number;
}
export interface RegionalLlmSettings {
  enabled: boolean;
  telegram_content_allowed: boolean;
  /** Kept for future paid providers; unused by the local model. */
  daily_budget_usd: number;
  telegram_legal_ref?: string | null;
  provider: RegionalLlmProvider;
  /** null: the server default model */
  model: string | null;
  max_daily_calls: number;
}
export interface RegionalSettings {
  publication_policy_by_reliability: Record<Reliability, PublicationPolicy>;
  thresholds: RegionalThresholds;
  digest: { time: string; timezone: string; enabled: boolean };
  global_critical_enabled: boolean;
  llm: RegionalLlmSettings;
  /** Publishing to the Telegram channel; off by default, switched with PUT /regional/settings/publishing. */
  publishing: RegionalPublishing;
  /** Image analysis (stage 5); off by default, switched with PUT /regional/settings/media. */
  media: RegionalMediaSettings;
  updated_by: Uuid | null;
  updated_at: IsoDateTime;
}
export interface RegionalPublishing {
  enabled: boolean;
  /** When publishing was last switched on: only incidents seen from then on are posted. */
  enabled_at: IsoDateTime | null;
  /** Admin opt-in (default off): posts no analyst approved may carry the LLM summary instead of the template. */
  auto_llm_summary: boolean;
}
/** GET /regional/settings `media` and the body of PUT /regional/settings/media (audited). */
export interface RegionalMediaSettings {
  /** Download, sanitize and OCR images of kept reports (needs the media worker). */
  enabled: boolean;
  /** Also describe images without personal data with the local vision model (needs `enabled` and the LLM on). */
  vision_enabled: boolean;
}
/** PUT /regional/settings/publishing; `auto_llm_summary` omitted or null keeps the current value. */
export interface RegionalPublishingInput {
  enabled: boolean;
  auto_llm_summary?: boolean | null;
}
export const PUBLISH_DECISIONS = ["auto", "auto_labeled", "review", "never"] as const;
export type PublishDecision = (typeof PUBLISH_DECISIONS)[number];
export const PUBLICATION_KINDS = ["post", "update", "digest"] as const;
export type PublicationKind = (typeof PUBLICATION_KINDS)[number];
export const PUBLICATION_STATUSES = ["pending", "sent", "retrying", "failed", "dead"] as const;
export type PublicationStatus = (typeof PUBLICATION_STATUSES)[number];
/** GET /regional/review (regional:review): incidents whose publication waits for an analyst. */
export interface RegionalReviewItem extends RegionalIncident {
  publish_decision: PublishDecision | null;
  publish_review: "approved" | "rejected" | null;
  /** update: a post was already sent; approving sends a reply to it */
  pending_kind: "post" | "update";
  /** Already masked. */
  claimed_victim: string | null;
  /** victim_disclosure "named" would show the organization (reliability A-B source or >= 2 independent families). */
  victim_may_be_named: boolean;
  /** Plain-text preview of the Telegram post. */
  preview: string;
}
/** POST /regional/incidents/{id}/publish | reject | edit-summary */
export interface RegionalPublishResult {
  incident_id: Uuid;
  publish_decision: PublishDecision;
  publish_review: "approved" | "rejected" | null;
  victim_disclosure: VictimDisclosure;
  summary_uz: string | null;
  summary_source: SummarySource | null;
  publishing_enabled: boolean;
  /** held: publishing is off; none: rejected or never publishable */
  scheduled: "post" | "digest" | "held" | "none";
}
export interface RegionalPublishInput {
  note?: string;
  victim_disclosure?: VictimDisclosure;
}
/** GET /regional/publications (regional:read): the publication log. */
export interface RegionalPublication {
  id: Uuid;
  incident_id: Uuid | null;
  channel_id: Uuid | null;
  channel_name: string | null;
  kind: PublicationKind;
  status: PublicationStatus;
  decision: PublishDecision | null;
  attempts: number;
  next_attempt_at: IsoDateTime | null;
  sent_at: IsoDateTime | null;
  telegram_message_id: number | null;
  reply_to_message_id: number | null;
  /** Sanitized; never contains the bot token. */
  last_error: string | null;
  digest_date: string | null;
  incident_count: number;
  created_at: IsoDateTime;
}
export interface RegionalSettingsInput {
  publication_policy_by_reliability: Record<Reliability, PublicationPolicy>;
  thresholds: RegionalThresholds;
  digest: { time: string; timezone: string; enabled: boolean };
  global_critical_enabled: boolean;
  llm: {
    enabled: boolean;
    telegram_content_allowed: boolean;
    daily_budget_usd: number;
    provider: RegionalLlmProvider;
    model: string | null;
    max_daily_calls: number;
  };
  legal_ref?: string | null;
}

// ---------- Module 8 overview (stage 7): GET /regional/overview ----------
/** Incidents with activity (last_seen_at) in the last `days` days, without those reviewed as irrelevant. */
export interface RegionalOverviewWindow {
  days: number;
  since: IsoDateTime;
  total: number;
  /** Incidents that name no country (e.g. global-critical KEV entries). */
  without_country: number;
  by_country: Record<string, number>;
  by_category: Record<string, number>;
  by_severity: Record<string, number>;
}
/** The Module 8 switches as stored (settings row, enabled sources); all off on a fresh install. */
export interface RegionalPipeline {
  llm_enabled: boolean;
  media_enabled: boolean;
  vision_enabled: boolean;
  publishing_enabled: boolean;
  telegram_sources_enabled: number;
  onion_sources_enabled: number;
}
export interface RegionalOverview {
  generated_at: IsoDateTime;
  windows: RegionalOverviewWindow[];
  pipeline: RegionalPipeline;
}
