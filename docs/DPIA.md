# SentinelCTI — Data Protection Impact Assessment (GDPR Art. 35)

| Field | Value |
|---|---|
| Document | DPIA-SENTINEL-001, version 0.1 (draft for DPO review) |
| Date | 2026-12-02 |
| Controller | `<Organization legal name>` (placeholder) |
| Processing owner | SOC manager (role) |
| Prepared by | Security architect (role), with the backend lead |
| DPO | `<DPO name / contact>` (placeholder); advice in §10 |
| Scope baseline | `main` at f801c5f. Implemented: Modules 1, 2 and 7. Planned: Modules 3–6, web frontend (feat/web), deployment (feat/deploy). Module 8 (Central Asia threat feed) as built through its Stage 7: §2.2, §3.1 and §8.2 (2026-12-03) |
| Related | [LIA.md](LIA.md) (LIA-SENTINEL-001), [THREAT_MODEL.md](THREAT_MODEL.md) (TM-xx risk ids), [DATA_MODEL.md](DATA_MODEL.md), [ARCHITECTURE.md](ARCHITECTURE.md) |

**Status words** used below: **Implemented** (code on `main`, path under `backend/`, with a test where one exists), **Designed (contract)** (specified in the design documents, no code yet), **Planned (feat/web)** / **Planned (feat/deploy)** (parallel streams, nothing in this repo yet), **Gap** (an action in §9).

This DPIA does not contain real personal data. Examples use `example.com` and documentation IP ranges.

---

## 1. Screening: is a DPIA required?

The EDPB-endorsed WP29 guidelines (WP248 rev.01) list nine criteria; processing that meets two or more usually needs a DPIA.

| # | Criterion | M1 Threat intel | M2 Breach exposure | M7 Alerting and reports | M5 Leaks (planned) | M6 Identity risk (planned) |
|---|---|---|---|---|---|---|
| 1 | Evaluation or scoring | IOC confidence (about indicators, not people) | Risk score per exposure | Alert risk score | — | **Yes**: risk score per customer identifier |
| 2 | Automated decision with legal or similar effect | No | No (a human triggers resets) | No | No | **Possible** (signup or login decisions) |
| 3 | Systematic monitoring | **Yes**: continuous collection of IPs, domains and URLs | **Yes**: daily monitoring of all employee accounts on org domains | Derived | **Yes**: watch of public sources | **Yes**: velocity counters |
| 4 | Sensitive or highly personal data | Rarely (URLs can embed personal data) | **Yes**: membership of a "sensitive" breach can reveal Art. 9 data; leaked passwords | Masked data only | **Yes**: leaked content | Possible proxies (line type, country) |
| 5 | Large scale | **Yes**: about 1M active IOCs, 50k new per day (ARCHITECTURE §8) | Medium: all accounts on org domains, incl. former staff | Medium | Unknown | **Yes**: every customer signup |
| 6 | Matching or combining datasets | **Yes**: several feeds, matched to org assets | **Yes**: HIBP data matched to org domains and to the IdP for resets | **Yes** | **Yes** | **Yes** |
| 7 | Vulnerable data subjects | No | **Yes**: employees (power imbalance) | Employees | Employees, third parties | Customers |
| 8 | Innovative technology | No | No | No | No | Possibly |
| 9 | Prevents use of a service or right | No | No | No | No | **Possible** |

**Conclusion**: a DPIA is required. Module 2 meets at least criteria 3, 4, 6 and 7 (systematic monitoring of employees with data of a highly personal nature). Module 1 meets 3, 5 and 6 because IP addresses are personal data when they relate to identifiable people (CJEU C-582/14 *Breyer*). Modules 5 and 6 need their own update of this DPIA before build (§8).

---

## 2. Description of the processing

### 2.1 Nature and context
SentinelCTI is an internal SOC platform. It watches external threats against the organization's own assets and accounts. It is single tenant and hosted by the organization (or a hosting processor). Analysts sign in through the corporate IdP with MFA. See ARCHITECTURE §2–§3.

### 2.2 Processing per module

| Module | Status | Purpose | Personal data categories | Data subjects | Sources | Recipients (internal / external) |
|---|---|---|---|---|---|---|
| **Foundation** (users, audit, sessions, processing records) | Implemented | Access control, accountability, security of the platform itself | OIDC subject, name, email, roles, last login; IP address and user agent per audited action; session data (Redis) | Platform users (analysts, admins, viewers) | IdP claims; HTTP requests | Admins (`audit:read`); `users:read` (analysts, admins) for assignment |
| **M1 Threat intelligence** | Implemented | Network and information security: detect malicious infrastructure and vulnerabilities affecting org assets (Recital 49) | IP addresses, domains, URLs (may embed names, emails or tokens), file hashes; no emails, no reporter or submitter names | Third parties: owners or users of compromised hosts, attackers, phishing victims named in URLs | NVD, CISA KEV, abuse.ch (URLhaus, MalwareBazaar, ThreatFox), AlienVault OTX, MISP communities, MITRE ATT&CK | SOC staff; machine clients with `service_reader` (SIEM/SOAR) via read and STIX/CSV export |
| **M2 Breach and credential exposure** | Implemented | Detect compromised credentials of accounts on org-owned domains and get them reset | Work email address (encrypted), blind index, masked form; breach name and data classes (e.g. passwords, stealer logs); sensitive-breach flag; reset status and reference | Employees, former employees, shared or functional mailboxes, aliases on org domains | HIBP domain search (`/breacheddomain/{domain}`) and breach catalogue | SOC analysts (masked by default; full with `read_pii`); admins for sensitive breaches; reset provider (org IdP or org ITSM webhook) receives one full email per reset |
| **M7 Alerting and reporting** | Implemented | Turn detections into prioritized alerts, notify responders, report to stakeholders | Alert titles and summaries (asset values, IOC values); masked email in exposure alert evidence; aggregate counts in reports | Same as M1/M2; recipients of notifications | M1/M2 events | Slack workspace, email recipients, webhook, SIEM (syslog CEF / Splunk HEC); report readers |
| **M3 Brand** / **M4 ASM** | Designed | Look-alike domains; exposure of org network services | WHOIS/registrant data of look-alike domains (M3); service banners of org hosts (M4) | Registrants of look-alike domains | CT logs, DNS, Shodan/Censys (verified CIDRs only) | SOC |
| **M5 Leak monitoring** | Designed | Detect leaked org data on approved public sources | Redacted snippets that may contain personal data | Employees, customers, third parties named in leaks | Approved public paste sites and channels (legal sign-off per source) | SOC reviewers |
| **M6 Customer identity risk** | Designed | Fraud prevention at signup/login for the org's own services | HMAC of the submitted identifier, score, reason codes, decision, minimized signals | Customers of the org's services | The identifier the customer submits; Twilio Lookup, disposable-domain list, MX check, reputation provider | The calling org service |
| **M8 Central Asia threat feed** | Implemented; every source and processing switch off by default (§8.2.1) | Network and information security: regional threat intelligence from published sources (Recital 49) | Masked report text that may name organisations and people; masked claimed victims (organisations); Telegram channel usernames and message ids; masked OCR text of images; image files for at most 7 days | Organisations in UZ, KZ, KG, TJ and TM and people named in published reports or shown in images (§8.2.2) | The admin-approved registry: RSS/HTML sites, GDELT, ransomware.live, public Telegram channels, owner-entered onion listings | SOC (`regional:*` roles); the public, through the organisation's Telegram channel, only if publishing is switched on (§8.2.6) |

### 2.3 Module 2 personal-data flow

```mermaid
flowchart LR
  A["Verified org domain<br/>(assets, admin-verified)"] -->|"domain name only"| H["HIBP domain search<br/>(external source)"]
  H -->|"alias → breach names"| W["Worker: exposure ingest<br/>processing record opened"]
  W -->|"skip fabricated / spam-list breaches"| W
  W -->|"AES-256-GCM email<br/>HMAC blind index<br/>masked form"| DB[("exposures")]
  W -->|"exposure.detected<br/>masked email only"| E["Alert engine"]
  E -->|"title without email"| N["Slack / email / SIEM"]
  DB -->|"masked by default;<br/>full with read_pii + audit"| UI["Analyst UI / API"]
  UI -->|"reset (analyst action)"| R["Org IdP (Keycloak) or org ITSM webhook<br/>full email, signed request"]
  DB -->|"365 d after closure"| P["Nightly purge"]
```

### 2.4 Processors, sources and transfers

| Party | Role (to be confirmed by DPO) | Data it receives | Location | Transfer safeguard |
|---|---|---|---|---|
| Hosting / cloud provider | Processor | Everything at rest (encrypted fields stay encrypted) | `<region>` placeholder; EEA region recommended | Art. 28 DPA; Chapter V only if outside the EEA |
| Corporate IdP (Keycloak self-hosted, or Entra ID / Okta / Google) | Processor (SaaS IdP) or internal | Platform users' identities; reset requests (Keycloak admin API) | Tenant region | Existing corporate DPA |
| Slack | Processor | Alert titles and summaries: asset values, IOC values, masked emails at most; report links | US-based provider | Art. 28 DPA; EU–US Data Privacy Framework or SCCs (DPO to confirm) |
| SMTP relay | Processor or internal | Same as Slack; opt-in report attachments (≤ 5 MB) | Org choice | Existing corporate DPA |
| SIEM (syslog CEF, Splunk HEC) | Internal or processor (Splunk Cloud) | Alert fields in CEF/JSON | Org choice | DPA and SCCs if SaaS outside the EEA |
| Org ITSM / reset webhook | Internal or processor | `{exposure_id, email, breach, requested_by, requested_at}`; sensitive breaches sent as `"restricted"` | Org choice | Existing corporate DPA |
| HIBP | Independent source (not a processor) | Receives only verified domain names and the API key | Australia (service operator) | Personal data flows *to* the controller; the request carries no personal data, so no Chapter V transfer by the controller |
| abuse.ch, OTX, NVD, CISA, MISP communities, MITRE | Independent sources | Receive API keys and time cursors only | Switzerland, US, community | No personal data exported |
| Module 8 sources: registry RSS/HTML sites, GDELT DOC API, ransomware.live PRO API | Independent sources | Receive a query or a time window (ransomware.live: the API key); nothing about data subjects | Per source; GDELT US, ransomware.live EU (to be confirmed) | Personal data flows *to* the controller and is masked before storage; no Chapter V transfer by the controller |
| Module 8 onion leak sites (Stage 6), read through Tor | Not a party: criminal operators whose listings are read passively | One GET per configured listing path through a Tor circuit; no login, form, cookie, message or payment, nothing about data subjects or the organisation | Unknown (onion services) | Nothing is sent to them; masked organisation-level claims flow *to* the controller |
| Telegram Bot API (`api.telegram.org`), Module 8 publishing (Stage 3) | Platform that carries the posts; recipients are the channel's audience | The rendered post (masked text about incidents at organisations; sector + country unless the victim may be named) and the bot token; nothing is read back except message ids | Telegram's infrastructure (outside the EEA; DPO to confirm) | Disclosure to the public by design: only masked, organisation-level content (contact data and identifiers masked). Off by default (`publishing.enabled`) |
| Local LLM (Ollama `qwen3.5:9b` on the platform host, through `ollama-proxy`) | Internal component, not a processor | Stored, masked, truncated item text (≤ 4000 characters); never Telegram content without the recorded legal basis | The platform host | No transfer: classification never leaves the host. A hosted fallback (OpenRouter) is undecided and would need this table, a DPA and a transfer assessment first |

The full email address leaves the platform only for a password reset, to org-owned endpoints (`app/exposure/reset.py`). Gap: email channel recipients are not restricted to org domains (TM-09).

---

## 3. Lawful basis

### 3.1 Basis per check type
Every check writes a `processing_records` row with `lawful_basis`, `purpose` and the reference that basis needs (`app/core/privacy.py::open_record`).

| `check_type` | Module | Basis (Art. 6(1)) | Reference | How it is set | Status |
|---|---|---|---|---|---|
| `feed_ingest` | M1 | (f) legitimate interests; Recital 49 | `LIA-SENTINEL-001` part A | Copied from `feed_sources.lawful_basis/purpose/lia_ref` (defaults in `app/models/intel.py`); the runner refuses a source without a valid basis (`app/feeds/runner.py`; `tests/integration/test_feeds_runner.py::test_source_without_a_valid_lawful_basis_never_runs`, `::test_source_lia_reference_and_previous_cursor_are_used`) | Implemented |
| `hibp_domain_search` | M2 | (f) legitimate interests | `LIA-SENTINEL-001` part B | Scheduled: `privacy.system_basis("hibp_domain_search")` (`app/exposure/service.py::check_all_domains`); manual: request body `{lawful_basis, purpose, lia_ref?, consent_ref?}` (`app/api/v1/exposures.py::request_check`; `tests/integration/test_exposure_api.py::test_check_requires_a_valid_lawful_basis`) | Implemented |
| `report_generation` | M7 | (f) legitimate interests | `LIA-SENTINEL-001` part C | `privacy.system_basis("report_generation")` (`app/reports/service.py`; `tests/integration/test_reports_generate.py::test_ad_hoc_generation_stores_file_hash_expiry_and_processing_record`) | Implemented |
| Alert creation and notification | M7 | (f), same basis as the originating check | `LIA-SENTINEL-001` part C | Derived processing; no separate record | Implemented |
| `asm_scan`, `brand_scan` | M3/M4 | (f) | LIA to be extended before build | Purposes pre-registered in `app/core/privacy.py::SYSTEM_PURPOSES` | Designed |
| `leak_watch` | M5 | (f), plus a legal sign-off per source | LIA to be extended | Purpose pre-registered | Designed |
| `identity_risk_check` | M6 | (b) contract or (a) consent; DPO to assess (f) with Recital 47 (fraud prevention) as an alternative | `consent_ref` NOT NULL (DATA_MODEL "Later phases") | Enum value reserved in `app/models/foundation.py::CHECK_TYPES` | Designed |
| `regional_watch` | M8 | (f) legitimate interests; Recital 49 | `LIA-SENTINEL-001` part D | Written per run of a published source; purpose and `lia_ref` from the source's registry profile (`app/regional/registry.py`, `app/core/privacy.py::SYSTEM_PURPOSES`) | Implemented |
| `darkweb_watch` | M8 | (f) legitimate interests | `LIA-SENTINEL-001` part D | Written per run of an owner-entered onion source (`app/regional/registry.py`) | Implemented |
| `media_analysis` | M8 | (f) legitimate interests | `LIA-SENTINEL-001` part D | Written per image intake, only while image analysis is on (`app/regional/media/intake.py`) | Implemented |
| `manual_lookup` | — | Not used | — | Enum value exists; no code path uses it. It must never become a lookup of arbitrary identifiers (TM-27, §9 DA-10) | — |

Platform users (logins, audit trail, sessions) are processed under Art. 6(1)(f) (security and accountability of the platform, Art. 5(2), Art. 32) and the employment-context rules that apply (Art. 88 and national law).

Consent is not used for employees: the power imbalance means it would not be freely given (EDPB Guidelines 05/2020 on consent).

### 3.2 How the database enforces the basis
- `processing_records.lawful_basis` and `purpose` are NOT NULL; `lawful_basis` is limited to the six Art. 6 values; `purpose` must be at least 10 characters.
- `ck_processing_records_lia_required`: `lawful_basis <> 'legitimate_interests' OR lia_ref IS NOT NULL`.
- `ck_processing_records_consent_ref_required`: `lawful_basis <> 'consent' OR consent_ref IS NOT NULL`.
- `performer_required`: a user or a named system performed the check.
- Defined in `app/models/foundation.py::ProcessingRecord` and in `migrations/versions/20261125_0001_initial_schema.py`; proven by `tests/integration/test_privacy.py::test_database_rejects_checks_without_a_valid_lawful_basis`. The same rules run earlier in pydantic so the API returns a clean 422 (`ProcessingBasis`; `tests/integration/test_privacy.py::test_basis_model_requires_matching_references`).
- Results cannot be stored without a record: `feed_runs.processing_record_id` and `exposures.detected_by_record_id` are NOT NULL foreign keys (`app/models/intel.py`, `app/models/exposure.py`).
- `result_summary` accepts only counts, flags and short codes without `@` (`app/core/privacy.py::_check_summary`; `tests/integration/test_privacy.py::test_result_summary_rejects_personal_or_structured_data`).
- Weakness: any non-empty `lia_ref` string passes. Manual checks should validate it against the approved register (TM-27).

---

## 4. Necessity and proportionality

### 4.1 Measures with evidence

| Principle | Measure | Evidence |
|---|---|---|
| Purpose limitation: own assets only | HIBP is queried only for `assets` rows with `type='domain'`, `verified_at` set and `monitor_hibp` on; DB CHECK `hibp_requires_verified_domain`; the service guard re-checks before each call; unverifying disables monitoring | `app/models/foundation.py`; `app/exposure/service.py::is_monitorable`; `tests/integration/test_exposure_service.py::test_guard_refuses_domains_that_are_not_verified_and_monitored`; `tests/integration/test_assets_api.py::test_hibp_monitoring_requires_a_verified_domain`, `::test_unverify_disables_monitoring` |
| No profiling of individuals | No endpoint accepts an email, phone number or handle as input; `/exposures` filters by status, asset, breach, severity only; `/exposures/check` takes an `asset_id` | `app/api/v1/exposures.py`; `app/exposure/schemas.py::CheckRequest` |
| Minimization at ingest (M1) | Email is not an IOC type; reporter, submitter, file names and comments dropped; URL user-info and fragments removed; non-global IPs dropped | `app/intel/connectors/otx.py::TYPE_MAP`, `app/intel/connectors/misp.py::SIMPLE_TYPES`, docstrings of `urlhaus.py`, `threatfox.py`, `malwarebazaar.py`; `app/intel/canonical.py`; `tests/unit/test_intel_canonical.py::test_never_returns_a_non_global_ip` |
| Minimization at ingest (M2) | Only aliases that appear in a breach are stored; fabricated and spam-list breaches skipped; one row per (address, breach) | `app/exposure/service.py::_store`; `tests/integration/test_exposure_service.py::test_records_counts_only_and_skips_spam_and_fabricated_breaches`, `::test_known_pairs_are_unchanged_on_the_next_run` |
| Confidentiality: encryption | Emails AES-256-GCM (Vault Transit in production) with a context as AAD | `app/core/crypto.py::encrypt_pii`; `app/config.py::_production_problems`; `tests/unit/test_crypto.py::test_wrong_context_fails_to_decrypt` |
| Confidentiality: blind index | Equality lookups use HMAC-SHA256 with a separate key; no decryption needed to find a record | `app/core/crypto.py::BlindIndex`; `tests/unit/test_crypto.py::test_blind_index_separates_domains_and_keys` |
| Confidentiality: masking | `j***@example.com` everywhere by default; full address only with `exposures:read_pii` (analyst, admin) and each such response audited as `exposure.pii_view` | `app/api/v1/exposures.py`; `tests/integration/test_exposure_api.py::test_list_masks_emails_without_read_pii`, `::test_list_returns_full_emails_to_pii_readers_and_audits_the_view` |
| Special-category caution | Breaches flagged sensitive by HIBP are shown as "restricted" without `exposures:read_sensitive` (admin only); a breach filter cannot probe them; the reset webhook never names them | `tests/integration/test_exposure_api.py::test_sensitive_breaches_are_restricted_without_read_sensitive`; `tests/integration/test_exposure_reset.py::test_webhook_never_names_a_sensitive_breach` |
| Masked downstream | Events, alert evidence and notifications carry the masked form only; exposure alert titles never contain the address | `tests/integration/test_exposure_service.py::test_each_new_exposure_emits_detected_with_masked_email_only`; `tests/integration/test_alerting_engine.py::test_exposure_alert_evidence_holds_no_personal_data`; `tests/unit/test_outputs_channels.py::test_email_never_includes_full_addresses_from_alert_text` |
| Aggregate-only reports | `breach_exposure` reports hold aggregates only (no addresses, not even masked; sensitive breaches never named); alert titles masked; TLP:AMBER+STRICT/RED values counted, not listed | `app/reports/generators.py`; `tests/integration/test_reports_generate.py::test_breach_exposure_is_aggregates_only`, `::test_ioc_digest_counts_everything_but_withholds_restricted_tlp_values` |
| Accountability | Counts-only processing-record summaries; every state change audited; notes are email-masked in the audit log | `tests/integration/test_privacy.py::test_result_summary_rejects_personal_or_structured_data`; `tests/integration/test_exposure_workflow.py::test_emails_typed_into_notes_are_masked_in_the_audit_log` |
| Storage limitation | Retention per data class with a nightly purge (§5) | `app/core/privacy.py::purge_expired`; `tests/integration/test_privacy.py::test_retention_purge_deletes_only_expired_data`, `::test_legal_hold_blocks_purge` |

### 4.2 Alternatives considered
| Alternative | Why not chosen |
|---|---|
| Query HIBP per email address | Needs a list of all employee addresses sent to a third party and per-person lookups; the domain search is less intrusive and needs domain ownership. |
| Store only the HMAC, no ciphertext | Resets need the address to reach the right account; the masked form alone is ambiguous. The ciphertext is kept, access-controlled and audited. |
| Notify all employees about every breach | Out of scope for the SOC; resets go through the org IdP, which emails the account owner. |
| Keep raw feed payloads for forensics | Not needed for detection; dropped (ARCHITECTURE §1). |

### 4.3 Remaining proportionality gaps
- HIBP returns every alias on the domain, including former employees and non-existent mailboxes. There is no reconciliation with the IdP directory, so exposures of people who have left are kept until someone closes them (DA-04).
- `read_pii` holders see full addresses on every list page instead of on an explicit reveal (TM-04, DA-01).
- Analysts with `read_pii` but without `read_sensitive` see the full address next to "Sensitive breach (restricted)", which still reveals that the person is in a sensitive breach (DA-02).
- URL indicators keep their query string, which may contain a phishing victim's address (TM-17, DA-07).

---

## 5. Retention

Defaults come from `backend/app/models/seed.py::DEFAULT_RETENTION_DAYS` and are stored in `retention_policies` (admin-editable through `PUT /api/v1/privacy/retention/{data_class}`, `retention:write`; allowed range 1–3650 days by DB CHECK). The purge job `sentinel.maintenance.retention_purge` runs nightly at 02:15 (`app/workers/tasks.py`), calls `app/core/privacy.py::purge_expired` and writes a `retention.purge` audit row with counts (`tests/integration/test_workers.py::test_retention_job_records_counts_in_audit_log`). A `legal_hold` flag per class blocks its purge.

| Data class | Default | What the purge deletes (from `purge_expired`) | PD? |
|---|---|---|---|
| `notifications` | 90 d | Status `sent`, `failed` or `dead`, created more than 90 d ago | Low (alert ids) |
| `alerts_closed` | 395 d | Status `resolved`, `false_positive` or `suppressed`, closed (or last updated) more than 395 d ago | Masked email in exposure evidence |
| `iocs_expired` | 180 d | Status `expired` or `false_positive` with `expires_at` more than 180 d ago; sightings cascade | IPs, URLs |
| `feed_runs` | 180 d | Runs started more than 180 d ago | No |
| `exposures_closed` | 365 d | Status `closed` or `false_positive`, closed (or last updated) more than 365 d ago | **Yes** |
| `event_outbox` | 30 d | Processed events (`done`) older than 30 d | Masked email |
| `reports` | 90 d | Reports past `expires_at` or older than 90 d, and their files (only inside the storage root) | Aggregates only |
| `processing_records` | 1095 d (3 y) | Records past their own `retention_until` (set at creation) that no remaining feed run or exposure references | No (counts and codes) |
| `regional_items` | 180 d | Items past `retention_until` or fetched more than 180 d ago (masked text only) | Masked; may name organisations |
| `regional_tombstones` | 14 d | Hashes of irrelevant items, `seen_at` older than 14 d | No |
| `regional_incidents` | 365 d | Incidents past `retention_until` (moves with `last_seen_at`) or last seen more than 365 d ago; their items stay, unlinked | Masked; masked claimed victim (an organisation) |
| `llm_cache` | 30 d | Cache entries past `expires_at` or created more than 30 d ago (validated model output, no input text) | Masked summaries at most |
| `regional_publications` | 730 d | Publication log rows (post, update, digest) created more than 730 d ago. No post text: ids, status, attempts, Telegram message ids, a sanitized error and a snapshot of severity, claim flag, source counts and CVEs | No (ids and counts); the incident it points to is purged on its own schedule (the FK is set to NULL) |
| `regional_media_files` | 7 d, strict | Quarantined image files (a metadata-free PNG, or the original until it is decoded) at `stored_until` or once older than the policy; a legal hold does not extend it, a longer policy is capped at 7 days. The media worker deletes each file before its deadline (every 15 min) and sweeps files no row refers to | **Yes**: an image may show people or documents |
| `regional_media_derived` | 180 d | Derived rows of an image (masked OCR text, validated vision fields, personal-data flag) older than 180 d, or once no item refers to the image | Masked OCR text |
| `audit_log` | 2555 d (7 y) | **Not purged by the job**: the table is append-only; retention is designed as monthly partition rotation, not yet implemented (TM-06) | IP, user agent, display names |

Not covered by a retention class today:
- Open exposures (`new`, `triaged`, `reset_requested`, `reset_completed`, `accepted_risk`) stay until closed. An accepted risk returns to `triaged` when `accepted_until` (≤ 365 d) passes (`sentinel.exposure.expire_accepted_risk`; `tests/integration/test_exposure_workflow.py::test_expired_risk_acceptances_return_to_triage_as_system`).
- `users`: anonymization 90 days after deactivation is designed (DATA_MODEL) but not implemented (TM-16).
- Redis: sessions expire after 30 min idle / 8 h absolute; OIDC login state after 10 min; rate-limit windows after 1 min; realtime messages are not stored.
- OpenSearch: derived IOC index, fully rebuilt weekly from PG (`sentinel.feeds.ioc_reindex`, Sundays), so purged IOCs disappear from it within a week.
- Audit anchors (`report_storage_dir/audit-anchors/*.jsonl`): hashes only, no PD.
- Breach catalogue (`breaches`): public data.
- After a closed exposure is purged, the next HIBP run re-creates it as new (TM-26, DA-05).

---

## 6. Data-subject rights

### 6.1 Procedures

| Right | Procedure | Limits | Target |
|---|---|---|---|
| Information (Art. 13/14) | Employee privacy notice (§7) covers HIBP as the indirect source (Art. 14(2)(f)). Platform users are informed at onboarding. | — | Before go-live |
| Access (Art. 15) | 1. The DPO verifies the requester. 2. An admin, in an audited session, computes the blind index of the requester's address, `crypto.get_blind_index().compute(address, domain="email")`, and selects `exposures` rows `WHERE email_hmac = :digest`. 3. Only those rows are decrypted. 4. The reply lists breach names (including sensitive ones, to the data subject), data classes, dates, status and reset history. No bulk decryption, no search by plain-text address. | Detection logic, other people's data and TLP-restricted source material are withheld (Art. 15(4), Recital 63). Gap: no tooling yet; today this needs a privileged shell (TM-15, DA-03). | 1 month (Art. 12(3)); internal target 15 working days |
| Access for third parties in threat data (IPs, URLs) | Search `/api/v1/iocs?q=<value>` for the value the requester provides. | Art. 11(2): the controller cannot identify these people without extra information from them. | 1 month |
| Rectification (Art. 16) | Wrong attribution (alias is not the person's, mailbox never existed) is handled by moving the exposure to `false_positive` with a note; it is then purged after 365 days. | HIBP data itself cannot be corrected by the controller. | 1 month |
| Erasure (Art. 17) | Closed and false-positive exposures can be deleted on request. Open exposures are kept until the credential is reset: compelling legitimate grounds of account security (Art. 17(1)(c), Art. 21(1)). | Without an HMAC suppression list the next HIBP run re-creates the row (DA-05). Audit rows are append-only and kept for accountability (Art. 17(3)(e) where claims are possible). | 1 month |
| Restriction (Art. 18) | Set `legal_hold` per data class, or keep the exposure in `accepted_risk` with a note. | Per-record hold does not exist (DA-03). | 1 month |
| Objection (Art. 21) | Balanced case by case (LIA §B). For former employees whose account no longer exists, the security purpose has ended: close and erase. | — | 1 month |
| Automated decisions (Art. 22) | Not applicable to M1, M2 and M7: scores prioritize analyst work; resets are human-triggered. Module 6: §8.1. | — | — |
| Platform users | Access to own audit entries and user record through the DPO; `users` anonymization after deactivation (TM-16). | Audit trail retained 7 years for accountability. | 1 month |

### 6.2 Tooling required
The blind index makes per-person lookup possible without decrypting everything. An audited CLI command (`dsar-lookup`, `dsar-erase`) with an HMAC suppression list should replace ad hoc SQL before go-live (DA-03, DA-05).

---

## 7. Transparency and consultation

### 7.1 Employee privacy-notice outline
1. Who is responsible: controller, DPO contact.
2. What we do: the SOC monitors public breach data (Have I Been Pwned) for accounts on the organization's own email domains, and threat-intelligence feeds for attacks on organization systems.
3. Why: to detect compromised credentials and get them reset before misuse (legitimate interests, LIA-SENTINEL-001).
4. What we keep: your work address (encrypted), the breach name and the types of data exposed, and what we did about it. We never receive or store your password.
5. Who sees it: SOC analysts under role-based access; most views show a masked address; every view of a full address is logged.
6. What happens when you are found: the SOC may trigger a password reset through the corporate identity provider; you receive the reset email from it.
7. Sensitive breaches: names of breaches HIBP flags as sensitive are visible only to a small admin group.
8. How long: closed cases are deleted 365 days after closure; processing records after 3 years; audit entries after 7 years.
9. What we do not do: no lookup of private addresses, no monitoring of personal accounts, no performance evaluation, no use for disciplinary purposes except where a security incident requires it under the incident policy.
10. Your rights and how to exercise them; right to complain to the supervisory authority.

### 7.2 Consultation
- **Works council / employee representatives**: where national law gives co-determination over technical systems able to monitor employees (for example Germany, BetrVG §87(1) no. 6), conclude a works agreement before Module 2 goes live. Placeholder: `<status, date>`.
- **Platform users**: informed through the SOC onboarding and the acceptable-use policy.
- **Data subjects' views (Art. 35(9))**: obtained through the works council where one exists; otherwise a short consultation with staff representatives. Placeholder.
- **Prior consultation (Art. 36)**: not expected if the residual risks in §8 stay Medium or lower after the actions in §9. DPO to confirm.

---

## 8. Risks to rights and freedoms

Likelihood and severity: Low, Medium, High. Residual assumes the listed implemented measures plus the planned items; open gaps are named.

| ID | Risk to data subjects | Likelihood | Severity | Measures (status) | Residual |
|---|---|---|---|---|---|
| R-01 | **Perceived surveillance**: employees feel watched, chilling effect, loss of trust | Medium | Medium | Domain-level only, no per-person lookups (implemented); masked by default (implemented); notice and works agreement (§7, to do); purpose excludes performance evaluation (policy) | Low after §7 |
| R-02 | **Wrong breach attribution**: an alias belongs to someone else, was recycled, or was fabricated in a breach, leading to unjustified suspicion or forced resets | Medium | Medium | Fabricated and spam-list breaches skipped (implemented); `false_positive` state with audit (implemented); reset only by analyst decision, via IdP email to the account owner (implemented); no directory reconciliation (DA-04) | Medium until DA-04 |
| R-03 | **Function creep toward lookups of arbitrary people** (e.g., HR or management asking the SOC to "check" a person) | Medium | High | No search-by-identifier endpoint (implemented); verified-asset guard plus DB CHECK (implemented); lawful basis on every check (implemented); HIBP answers only for domains verified on the subscription (external); asset verification is attestation only (TM-01, DA-06); `lia_ref` free text (TM-27); Module 6 design forbids identifier search (designed) | Medium until TM-01 |
| R-04 | **Unauthorized access to PII** by insiders or compromised accounts | Medium | High | RBAC with `read_pii`/`read_sensitive` (implemented); `pii_view` audit (implemented); MFA (implemented, IdP-dependent); encryption at rest (implemented); bulk paging with full addresses possible (TM-04, DA-01); no session revocation on deactivation (TM-03) | Medium until DA-01 |
| R-05 | **Breach of the platform itself** (DB dump, stolen backup, compromised worker) | Low | High | AES-GCM + Vault Transit, keys outside the DB (implemented); secrets write-only (implemented); hardened API (THREAT_MODEL §5); network controls and image hardening (planned feat/deploy); supply-chain gaps (TM-19) | Medium until feat/deploy |
| R-06 | **Inference of special-category data** from membership of a sensitive breach (e.g., a dating or adult site) | Low | High | Breach name and data classes hidden without `read_sensitive` (implemented); reset webhook never names it (implemented); but the full address is still shown next to "restricted" to `read_pii` holders (DA-02) | Medium until DA-02 |
| R-07 | **Excessive retention** of audit IPs, users, open cases of leavers | High | Low | Nightly purge for nine classes (implemented); audit partition rotation (TM-06), users anonymization (TM-16), leaver reconciliation (DA-04) open | Medium |
| R-08 | **Third-party personal data in threat intelligence** (home-router IPs, victims' addresses in phishing URLs) shared onward | Medium | Low | Email not an IOC type; reporter names dropped; non-global IPs dropped (implemented); exports TLP-unaware (TM-08); URL query strings kept (TM-17) | Low–Medium |
| R-09 | **Transfers to processors outside the EEA** (Slack, SaaS SIEM) | Medium | Low | Masked or no PD in notifications (implemented); DPAs and transfer tools (to do, DPO); email recipients unrestricted (TM-09) | Low after DPAs |
| R-10 | **Re-identification through the blind index** if the blind-index key and the database both leak (work addresses are guessable) | Low | Medium | Separate key; production requires it (implemented); move to Vault and document rotation (TM-22) | Low |

### 8.1 Module 6 — customer identity risk (planned)
Must be re-assessed in this DPIA before build. Design commitments (BACKLOG Phase 4, DATA_MODEL "Later phases"):
- **Art. 22 analysis**: a signup or login decision based only on the score can have a similarly significant effect (refused service). The service must offer "allow / step-up / review", not an automatic final refusal, unless Art. 22(2)(a) (necessary for the contract) is documented and the Art. 22(3) safeguards exist: human intervention, the customer's right to express a view and to contest.
- **Explainability**: each decision returns a score 0–100 and reason codes (e.g., `disposable_email_domain`, `velocity_exceeded`, `phone_line_voip`) that the calling service can show or explain on request.
- **Human review and appeal**: a review queue for refused or stepped-up cases; a documented appeal channel with a response SLA.
- **Bias review**: before launch and yearly, check whether signals act as proxies for protected characteristics (country codes, line types, low-cost providers); drop or cap such signals; record the review.
- **Minimization**: no raw identifiers stored, only keyed HMACs; minimized signals; `retention_until` ≤ 30 days; velocity counters in Redis with TTL.
- **No profiling across identifiers or platforms**: identifiers are never joined to each other; no cross-platform account discovery; no API searches by identifier, enforced by a contract test (BACKLOG ID-03).
- **Basis**: `consent_ref` required by the DB design, or contract; the calling service must hold the consent or contract record.

### 8.2 Module 8 — Central Asia threat feed (as built)
Module 8 collects threat information that is already **published** about organisations in Uzbekistan, Kazakhstan,
Kyrgyzstan, Tajikistan and Turkmenistan, turns it into incidents for the SOC and, if the owner switches it on, posts
short Uzbek summaries to the organisation's public Telegram channel. Its boundary is the owner-approved amendment to
guardrail 1 (2026-12-02): only published threat information, from the admin-approved registry; no scanning, probing
or logging into third-party assets; no contact with actors. Code: `backend/app/regional/`; flows: ARCHITECTURE
§3.1a–§3.1g; security: THREAT_MODEL AC-13 to AC-20. This section describes the module as built through its Stage 7
and is the documented analysis that closes **DA-12** (§8.2.12). It contains no legal conclusion: the questions that
depend on a lawyer are listed in §8.2.11 and stay open.

#### 8.2.1 Purpose, lawful basis and switches
- **Purpose**: network and information security, regional threat intelligence (Recital 49): knowing early about
  attacks, leaks, fraud campaigns and vulnerabilities that hit organisations in the region, including the
  organisation's own assets and its sector.
- **Basis**: Art. 6(1)(f) legitimate interests, LIA-SENTINEL-001 Part D (LIA.md). Which basis the local law of the
  organisation and of the five countries offers is open lawyer question L12 (§8.2.11).
- **Processing records**: every run of a published source writes a `regional_watch` record, every run of an onion
  source a `darkweb_watch` record, every image intake a `media_analysis` record (purposes in
  `app/core/privacy.py::SYSTEM_PURPOSES`; `lia_ref` from the source profile, else the platform default
  `LIA-SENTINEL-001`, `app/regional/registry.py`). Every regional source also has a `legal_ref` and an approver in
  its registry profile.
- **What is off until an admin or the owner switches it on** (none of these was switched on in the build):

  | Processing | Switch | Default |
  |---|---|---|
  | Collecting from a source | the source's `enabled` flag; sources are created disabled, each with a `legal_ref` and an approver | Off |
  | Local LLM classification | `regional_settings.llm.enabled`, a configured `SENTINEL_REGIONAL_LLM_URL` (compose profile `llm`) | Off |
  | Telegram content in the LLM | `llm.telegram_content_allowed` **and** `llm.telegram_legal_ref` | Off |
  | Image analysis | `media.enabled` and the `media-worker` (compose profile `media`; Kubernetes replicas 0) | Off |
  | Image description by the model | `media.vision_enabled` (needs `media.enabled` and `llm.enabled`) | Off |
  | Publishing to the Telegram channel | `publishing.enabled` and an enabled `telegram` channel marked `regional_feed` | Off |
  | LLM summaries in unreviewed posts | `publishing.auto_llm_summary` | Off |
  | Onion listings | an `onion` source the owner types in, and `tor` + `darkweb-worker` (compose profile `darkweb`; Kubernetes replicas 0) | Off |
  | IP-to-country ranges (RIPE NCC) | the refresh task is not scheduled (BACKLOG RG-02b) | Off |
  | Global-critical incidents from CISA KEV | `global_critical_enabled`; uses the CVE id only, no personal data | On |

#### 8.2.2 Data subjects in published reports
Victims in this module are organisations, but published reports also mention people. Who can appear, and what the
platform keeps:

| Who | Where they appear | What is kept | Who can see it | Published to the channel? |
|---|---|---|---|---|
| Organisations reported or claimed as victims (a sole trader or a small practice can be an identifiable person) | Report text; `claimed_victim` from ransomware.live and onion listings | The name, masked by `redact_text`; the incident's `victim_disclosure` defaults to `sector_only` | The masked name: `regional:review` only; everyone else sees sector and country | Only with `victim_disclosure = named` (set by `regional:review`, audited) **and** an A–B source or two independent source families; never for ransomware.live or onion incidents |
| People named in report text: employees, officials, spokespeople, suspects, researchers | Article snippets, Telegram posts, OCR text, onion listing snippets | Names are not detected or masked; contact data and identifiers are (§8.2.3); the snippet is at most 1000 characters, never the full text | `regional:read` (admin, analyst, viewer) | The incident title is never posted; an unreviewed post carries the template summary, which names no one; an LLM or analyst summary only after an analyst's approval (or the admin opt-in), post-validated |
| Authors: journalists, channel owners, Telegram post authors | Bylines, signatures, forwards, replies | No author field exists. Telegram authors, signatures, forwards, replies, reactions and views are never read (`app/regional/telegram/observe.py`); a byline that sits inside the selected article text can remain in the snippet | As above | No |
| Threat actors (groups, aliases of individuals) | Report text; the group of a claim | Actor names only as dictionary terms with a published `source_ref`, and the group the owner configured for an onion source | `regional:read` | Not in the template summary; an approved summary may name a group |
| People shown in images (faces, identity documents, lists of people) | Telegram photos, RSS enclosures, an article's `og:image` | No image in the database or the UI; a metadata-free PNG for at most 7 days; masked OCR text. A detected document or list of people: the file is deleted at once and the item goes to review | Derived fields; the OCR text of a personal-data image: `regional:review` only | Never |
| People whose data was stolen (customers and staff of a victim) | Leaked files and "proof" samples behind a claim | Nothing: no file, archive or sample is ever downloaded, only listing metadata | — | Never |
| Channel members and commenters on Telegram | Member lists, comments | Never read | — | — |

There is no search by person, no profile and no join across sources about a person; the asset matcher compares
reports with the organisation's own verified assets only.

#### 8.2.3 Minimisation and masking
- **Masking before storage.** HTML is stripped (nh3) and `redact_text` (`app/core/redact.py`) masks e-mail
  addresses, phone numbers of the five countries, payment cards, national ids (JShShIR/PINFL, IIN/BIN), passport
  numbers, secrets and street addresses before anything is stored; raw text is never persisted. Title and snippet
  are cut on word boundaries; no full article text is kept. URLs are canonicalised without tracking parameters.
  IOCs and CVE ids are left as they are.
- **Irrelevant items are not kept.** An item below the region threshold is deleted; only its hashes stay, for 14
  days, so it is not fetched again.
- **No person data is derived.** Person names are not extracted; actors are dictionary terms; victims are
  organisations, masked and shown only to reviewers unless the incident may name them.
- **Telegram**: one observation boundary keeps the channel username (from the source config), message id, date,
  masked text, message URL and an attachment flag or attachment-metadata hashes; any other field is refused
  (`check_minimal`). Media are never downloaded through MTProto; groups are never read.
- **Onion listings**: per listing only the masked claimed victim, the date, the configured group and a masked
  snippet in which the victim's name is replaced by `[claimed victim]`; no page, file, link or URL is stored.
- **Images**: derived fields only (kind, size, masked OCR text of at most 4,000 characters, validated vision
  fields, a personal-data flag); EXIF/GPS and other metadata never leave the sandbox.
- **LLM**: the model sees stored, masked text cut to about 4,000 characters; its cache holds validated output, no
  input text; usage counters hold numbers only.
- **Publication log**: ids, status, attempts, Telegram message ids and a snapshot of severity, claim flag, source
  counts and CVE ids; no post text. Events (`regional.item_created`, `regional.item_published`,
  `regional.asset_match`) carry ids only.

#### 8.2.4 Retention per class
Defaults from §5, purged nightly by `sentinel.maintenance.retention_purge` (a legal hold blocks the purge of its
class, except for image files):

| Data class | Default | Personal data |
|---|---|---|
| `regional_items` | 180 d | Masked text; may name organisations and people (§8.2.2) |
| `regional_tombstones` | 14 d | No (hashes) |
| `regional_incidents` | 365 d after the last sighting | Masked; masked claimed victim |
| `llm_cache` | 30 d | Masked summaries at most |
| `regional_publications` | 730 d | No (ids and counts) |
| `regional_media_files` | 7 d, strict: deleted by the media worker before the deadline; a legal hold does not extend it | **Yes**: an image may show people or documents |
| `regional_media_derived` | 180 d, or sooner once no item refers to the image | Masked OCR text |
| `processing_records` | 1095 d | No |
| `feed_runs` | 180 d | No (sanitized errors name no onion host) |

#### 8.2.5 The local LLM and the gates
- **Local only.** Classification, summaries and image descriptions use a model on the platform host (Ollama,
  `qwen3.5:9b`) behind `ollama-proxy`, which passes only the chat, tags and version calls. No collected text or
  image is sent to a third party for this, and none crosses a border. A hosted fallback is undecided (BACKLOG
  RG-02a); it would need a DPA, a transfer assessment (§2.4) and lawyer question L2 first.
- **Gates** (`app/regional/llm/gate.py`), all checked before any call: Telegram text and images need
  `telegram_content_allowed` **and** a recorded legal reference (both off); onion content never reaches a model, and
  no setting changes that; an image with personal data, or one whose OCR failed, never reaches a model; a daily call
  cap and a single in-flight lock bound the volume.
- **Post-validation**: countries without evidence in the input are dropped, and a summary that adds countries,
  indicators or Cyrillic text is dropped; a vision answer must be supported by the OCR text.

#### 8.2.6 Disclosure: publishing to the Telegram channel
Posting is a **disclosure** of processed information to the public, so the defaults are restrictive:
- **Off by default.** `regional_settings.publishing.enabled` is false; only `regional:configure` switches it on
  (audited `regional.settings.publishing`). Switching it on never posts the backlog: only incidents seen afterwards,
  or approved by an analyst within the 72 h publication window. While it is off the decision is still computed and
  the review queue works, but nothing is sent (tested).
- **Victim disclosure.** A post never carries the incident title (it may contain the masked victim). It names the
  organisation only as described in §8.2.2; otherwise it says sector and country. A summary that contains the
  claimed victim falls back to the template summary when the victim may not be named.
- **No unreviewed LLM text.** A post or digest line that no analyst approved carries the template summary, built
  only from structured fields (category, severity, countries, CVE ids, claim flag, source count) and naming no one.
  The LLM summary is used only after an analyst approves the publication (the review queue shows the exact text
  first, and the analyst can replace it), when an analyst wrote the summary, or when an admin opts in with
  `publishing.auto_llm_summary` (off, audited).
- **No personal data in posts.** Posts are built from masked incident fields and at most one link (the stored
  source URL of the best-graded source; never an onion, ransomware.live, download or credential-bearing URL). URLs,
  IP addresses and domains in the text are defanged. Attacker claims carry a claim label; `auto_labeled` posts an
  "unverified" label.
- **Human review where the risk is higher.** Telegram-sourced incidents are published only after an analyst
  approves them; uncorroborated claims and weakly graded sources need review; an incident with a personal-data image
  is capped at review; ransomware.live and onion incidents are never published. Every approve, reject and summary
  edit is audited.
- **Record of what was disclosed.** `regional_publications` (730 d); nothing goes to `alerts` or `notifications`.
  Since Stage 7 a sent post or update marks the incident's `relevant` items `published` (event with ids only).
- **Secrets.** The bot token is a Vault-encrypted channel secret, never returned, logged or audited, and masked in
  URLs and errors (tested).
- **Not yet in place**: a correction or retraction procedure for a sent post (BACKLOG RG-14), the native-speaker
  review of the Uzbek wording (RG-03a), and the lawyer's answers in §8.2.11. Publishing stays off until then.

#### 8.2.7 Reading Telegram
`telegram_web` reads the public web preview `t.me/s/<username>` with no account (the default); `telegram_mtproto`
reads through a separate reader account, per source, for channels without a preview.
- **Owner decision of 2026-12-02** (also in BACKLOG RG-04/RG-10). MTProto reading is built and its login is allowed
  **before** the lawyer answers L7 (Telegram's terms); the owner accepts that risk. The Telegram→LLM gate stays
  closed (§8.2.5; tested end to end in `test_regional_telegram.py`).
- **Read only, no joins, no profiling.** The MTProto client allows only resolve-username, channel information and
  history requests (the login adds the sign-in calls); join, send, contacts and participants are refused before
  they are sent. Invite links need a recorded owner approval and still fail with `invite_join_not_implemented`.
- **Secrets.** The api_id/api_hash and the session string are Vault-encrypted integrations. The phone number, the
  login code and the 2FA password are typed by the owner at `make telegram-login` and are never stored, printed,
  logged or audited.
- **Account-ban risk.** Telegram may limit or ban an account that it considers abusive. The reader account is a
  separate account (a separate SIM is recommended), never a person's own, so a ban costs only the reader. The
  reader stays well inside limits: one client, at most 100 messages per run, runs at least 900 s apart, no update
  stream; a flood wait above 60 s pauses the source until Telegram's retry time.

#### 8.2.8 Images
Images attached to kept reports are read for what they say (a defacement banner, a leak-claim screenshot, a
phishing page); the platform keeps text, not images.
- **Off twice by default** (§8.2.1); while off, no image URL is even kept.
- **Minimisation** as in §8.2.3: the original is deleted right after decoding; the sanitized PNG (no EXIF/GPS, ICC,
  XMP or text chunks; tested with a generated GPS-tagged JPEG) waits in a quarantine volume only the media worker
  mounts and is deleted no later than 7 days after the fetch; no endpoint serves an image.
- **Identity documents and lists of people.** OCR text is checked for a passport/ID machine-readable zone,
  identity-document field labels (seven languages) and lists of contact data or identifiers. On a hit the PNG is
  deleted at once, `contains_personal_data` is set, the item goes to `needs_review`, its incident is published only
  after an analyst approves it, the masked OCR text is shown to `regional:review` only, and no model sees the image.
  The detector errs towards "personal"; faces or photos of people without text are **not** detected (§8.2.10).
- **Security of processing (Art. 32).** Images are decoded only in the media worker, in a child process with
  memory, CPU, file-size and time limits and no secrets; decompression bombs, polyglots, mismatched magic bytes and
  oversized files are refused (tested; THREAT_MODEL AC-15).

#### 8.2.9 Onion listings
Some ransomware groups list the organisations they claim to have attacked only on an onion site. The reader turns
those listing pages into unverified claims about organisations; the stolen data itself stays out of the platform.
- **Owner rules.** The owner enters every onion address personally; no address is searched for, guessed, seeded or
  proposed (onion candidates are impossible by DB CHECK). A source needs `regional:configure` and a `legal_ref`
  (audited), is created disabled, and runs only while the operator starts compose profile `darkweb`. Reading is
  passive: listing pages only; no login, CAPTCHA, form, JavaScript, download or link following, and actors are
  never contacted.
- **Minimisation** as in §8.2.3: only `text/html` up to 2 MB is read (tested); contact data and identifiers in a
  listing are masked before storage (tested with a listing that quotes a contact address and a phone number).
- **No LLM, no publication.** Onion content never reaches any model (`classify_note = onion_gate`), an image linked
  to an onion item is never described, onion sources are locked to publication policy `never`, and an incident with
  an onion report is never posted. The claims are internal corroboration for analysts, labelled as unverified.
- **Security of processing.** The darkweb worker parses hostile pages without JavaScript, has no route but Tor (no
  internet network, no DNS, no Vault token), and never names the site in errors; onion names never reach a DNS
  resolver anywhere in the platform (THREAT_MODEL AC-18).

#### 8.2.10 Residual risks

| ID | Risk to data subjects | Likelihood | Severity | Measures | Residual |
|---|---|---|---|---|---|
| R-11 | **A false or unverified claim names an organisation publicly**; for a sole trader or small practice this is a natural person | Low while publishing is off; Medium once on | High | Publishing off by default; naming needs `named` plus strong evidence; claims labelled; template summaries; review queue; ransomware.live and onion never published (§8.2.6). No correction procedure yet (RG-14) | Medium once publishing is on, until RG-14 and the lawyer's answers (L5) |
| R-12 | **People named in report text** are kept for 180 days and visible to `regional:read` (names are not masked) | Medium | Low | Short snippets, no full text; contact data and identifiers masked; no person search or profile; not published unless an analyst approves a summary | Low |
| R-13 | **Photos of people without text** stay up to 7 days and, with the vision switch on, may be described by the local model (BACKLOG RG-05c) | Low | Medium | Both media switches off; derived-only UI; strict 7-day deletion; the description is limited to kind, domains, organisations and actors and is dropped when the OCR text does not support it | Low with vision off; DPO view needed before it is switched on (DA-15) |
| R-14 | **OCR misses a document** (handwriting, low contrast), so it is not flagged | Low | Medium | 7-day file limit; derived-only UI; masked OCR text | Low |
| R-15 | **Leak-site listings link organisations or a named person to a crime**; a listing may name a person (a sole trader, a quoted contact) | Medium | Medium | Victim masked and replaced in the snippet; snippet ≤ 1000 characters; no model, no publication; 180-day retention | Low–Medium; lawyer question L6 |
| R-16 | **Telegram content processed in breach of Telegram's terms**, or the reader account banned | Medium | Low | Web preview by default; read-only allowlist; Telegram→LLM gate closed; minimal fields | Owner-accepted (2026-12-02) pending L7 |
| R-17 | **Function creep**: the regional feed used to watch a person (a journalist, an activist) | Low | High | Sources must be threat-information sources approved with a `legal_ref`; no search by person and no person profile; dictionary terms are countries, cities, organisations, actors and keywords, and every source and dictionary change is audited, so a person's name added as a term would show in the audit log | Low |

#### 8.2.11 Open lawyer questions per country
The questions are in **LEGAL_QUESTIONS.md**, the questionnaire for the organisation's lawyer (Uzbek, 2026-12-02,
kept with the module plan outside this repository; its §3 says which answers are needed before which stage). They
are **open**, and this DPIA does not answer them. Until they are answered, the features that depend on them stay
off, as the questionnaire itself states.

| Country | Open questions (ids in LEGAL_QUESTIONS.md) | Features that wait for the answer |
|---|---|---|
| Uzbekistan (UZ) | L1 personal-data law: is masked public threat information personal data; server localisation; registration of the database. L2 masked text to a foreign LLM provider as a cross-border transfer (no such provider is used). L3 cybersecurity law: limits on publishing attacks on critical information infrastructure; any duty to notify the competent authority. L4 status of the channel (mass media or blogger) and its duties. L5 naming an organisation in an unverified claim; the "unverified claim" label; the correction and rebuttal procedure. L6 reading onion listings and any restriction on anonymisers. L8 copyright of the "headline + own 2–4 sentence summary + link" format. L12 the local equivalent of the legitimate-interests basis. Q7.6 re-telling a Telegram post with a link. Q7.9 processing names of third parties from public posts without consent; database registration and localisation. Q7.10 restrictions or licences for a private organisation's regular monitoring of public Telegram channels | Publishing; Telegram reading; onion reading; the basis recorded in processing records |
| Kazakhstan (KZ) | L11: do Kazakhstan's laws (personal data, business reputation, information) apply when the channel reports on Kazakh organisations? | Publishing about KZ organisations; onion listings about them |
| Kyrgyzstan (KG) | L11, as for KZ | Publishing about KG organisations; onion listings about them |
| Tajikistan (TJ) | L11, as for KZ | Publishing about TJ organisations; onion listings about them |
| Turkmenistan (TM) | L11, as for KZ | Publishing about TM organisations; onion listings about them |

Questions that are not tied to one country: L7 (Q7.1–Q7.5, Q7.7, Q7.8) Telegram's terms, including the reader
account, AI use of Telegram content, the bot's privacy policy and what applies when the terms are breached; L9 the
ransomware.live terms (French law); L10 the RIPE NCC terms for IP-to-country data. Two further facts for the lawyer:
the questionnaire asks the L1, L3, L5 and L6 points for Uzbekistan only, so the country-specific versions for KZ,
KG, TJ and TM may have to be added once L11 is answered; and the platform's hosting location, which several answers
may depend on, is still an open owner decision (REGIONAL_PLAN §E.18).

#### 8.2.12 Status of DA-12
DA-12 is closed as a documented analysis (2026-12-03): data subjects in published reports (§8.2.2), minimisation
and masking (§8.2.3), retention per class (§8.2.4), the local LLM and the Telegram and onion gates (§8.2.5,
§8.2.7, §8.2.9), disclosure by publishing (§8.2.6), images (§8.2.8) and the residual risks (§8.2.10). Still open,
tracked in §9: the DPO's review and sign-off of this section and of LIA Part D (§10), the lawyer's answers in
§8.2.11 (DA-14), and the DPO's view on photos of people without text before the vision switch is turned on
(DA-15).

### 8.3 Module 5 — leak monitoring (planned)
- Approved-source registry with a legal sign-off reference per source (BACKLOG LK-01); no closed or criminal forums without explicit legal approval. Module 8's registry (a `legal_ref` and an approver per source) is the pattern to reuse.
- Watch terms limited to the org's domains, brands and project names.
- **Redaction at capture**: secrets and personal data masked before storage; no raw dumps stored.
- **Human review before escalation**: an alert is created only when a reviewer escalates a hit (DATA_MODEL `leak_hits.review_status`).
- Short retention for unescalated hits (proposal: 30 days).
- This DPIA must be updated for Module 5 before its build starts (DA-13).

---

## 9. Actions

| ID | Action | Linked risk | Owner | Due |
|---|---|---|---|---|
| DA-01 | Reveal-on-demand for full addresses (audited, with a reason), per-user daily cap, alert on `exposure.pii_view` volume | R-04, TM-04 | Backend lead | Before go-live |
| DA-02 | For sensitive exposures, return the masked address unless the caller has both `read_pii` and `read_sensitive` | R-06 | Backend lead | Before go-live |
| DA-03 | Audited DSAR tooling: lookup by blind index, per-record export and erase, per-record hold | §6, TM-15 | Backend lead, DPO | Before go-live |
| DA-04 | Reconcile aliases with the IdP directory: mark non-existent or deactivated accounts and close their exposures automatically | R-02, R-07 | Backend lead | Before go-live |
| DA-05 | HMAC + breach suppression list so erased or purged pairs are not re-created | §5, §6, TM-26 | Backend lead | Before go-live |
| DA-06 | Real asset verification (DNS TXT, HIBP subscribed-domain reconciliation), evidence required, second approver for `manual_approval` | R-03, TM-01 | Backend lead | Before go-live |
| DA-07 | Mask email-like and token-like values in URL indicators | R-08, TM-17 | Backend lead (intel) | Next release |
| DA-08 | Implement audit partition rotation and `users` anonymization | R-07, TM-06, TM-16 | Platform lead, backend lead | Next release |
| DA-09 | Sign DPAs and confirm transfer tools for Slack, SIEM and hosting; restrict email recipients to org domains | R-09, TM-09 | DPO, SOC manager | Before go-live |
| DA-10 | Validate `lia_ref` against a register; remove or guard the unused `manual_lookup` check type | R-03, TM-27 | Backend lead, DPO | Next release |
| DA-11 | Publish the employee notice; conclude the works agreement where required | R-01 | DPO, HR | Before go-live |
| DA-12 | Module 8 section of this DPIA: data subjects in published reports, minimisation, masking, retention per class, the local LLM, the Telegram and onion gates | §8.2 | Security architect | **Closed 2026-12-03** as a documented analysis (§8.2.12); DPO review and sign-off in §10 |
| DA-13 | Update this DPIA for Modules 5 and 6 before their build starts (the former scope of DA-12) | §8.1, §8.3 | DPO, security architect | Before Phase 4/5 |
| DA-14 | Obtain the lawyer's answers to the Module 8 questions (§8.2.11, LEGAL_QUESTIONS.md) and record them in §8.2 and LIA Part D; the features they gate stay off until then | R-11, R-15, R-16 | Owner, DPO | Before publishing, Telegram→LLM or onion reading is switched on |
| DA-15 | DPO view on photos of people without text (BACKLOG RG-05c) before `media.vision_enabled` is switched on | R-13 | DPO | Before the vision switch |

---

## 10. DPO advice and sign-off

| Item | Content |
|---|---|
| DPO advice (Art. 35(2)) | `<advice text>` |
| Was the advice followed? | `<yes / partly / no, with reasons>` |
| Residual risk accepted by | `<name, role>` (processing owner) |
| Decision | `<proceed / proceed with conditions DA-xx / do not proceed>` |
| Prior consultation needed (Art. 36)? | `<yes / no>` |
| Signatures and dates | DPO `<…>`; processing owner `<…>`; CISO `<…>` |

### 10.1 Review triggers and cadence
- Every 12 months, or sooner when:
  - a new module (3, 4, 5, 6) or a new data source or recipient is added;
  - a new processor or a transfer outside the EEA is introduced;
  - a personal-data breach or a near miss involves the platform;
  - an action in §9 is closed or its due date is missed;
  - a supervisory-authority decision or guidance changes the assessment;
  - the HIBP service, its terms, or its verification model changes.
- Linked documents: re-check LIA-SENTINEL-001 at the same time.
