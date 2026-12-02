# SentinelCTI — Data Protection Impact Assessment (GDPR Art. 35)

| Field | Value |
|---|---|
| Document | DPIA-SENTINEL-001, version 0.1 (draft for DPO review) |
| Date | 2026-12-02 |
| Controller | `<Organization legal name>` (placeholder) |
| Processing owner | SOC manager (role) |
| Prepared by | Security architect (role), with the backend lead |
| DPO | `<DPO name / contact>` (placeholder); advice in §10 |
| Scope baseline | `main` at f801c5f. Implemented: Modules 1, 2 and 7. Planned: Modules 3–6, web frontend (feat/web), deployment (feat/deploy) |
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

### 8.2 Module 5 — leak monitoring (planned)
- Approved-source registry with a legal sign-off reference per source (BACKLOG LK-01); no closed or criminal forums without explicit legal approval.
- Watch terms limited to the org's domains, brands and project names.
- **Redaction at capture**: secrets and personal data masked before storage; no raw dumps stored.
- **Human review before escalation**: an alert is created only when a reviewer escalates a hit (DATA_MODEL `leak_hits.review_status`).
- Short retention for unescalated hits (proposal: 30 days).

Module 8 (Central Asia threat feed), Stage 1 (2026-12-02): under the owner-approved amendment to guardrail 1, this
module will read threat information already *published* about third parties in Uzbekistan, Kazakhstan, Kyrgyzstan,
Tajikistan and Turkmenistan, from an admin-approved registry only. Stage 1 adds the registry (a `legal_ref` and an
approver per source; sources are created disabled), PII and secret masking before storage (`app/core/redact.py`;
raw text is never persisted), storage of masked items (`regional_items`, 180-day retention, a `regional_watch`
processing record per run) and a region dictionary. It adds **no collectors**: no regional source can be enabled
yet, so no personal data is processed. Telegram content is not sent to an external LLM unless an admin records a
legal reference, and the default is off. The full DPIA update for Module 8 (sources, data subjects in published
reports, Telegram, images, onion listings, local law questions) lands before Stage 2 goes live; DA-12 stays open.

Module 8, Stage 2 (2026-12-02): collectors for RSS, HTML, the GDELT DOC API and ransomware.live, the region filter,
local-LLM classification and incident clustering. Facts relevant to this assessment:
- **Masking first, then everything else.** The pipeline reads only stored, masked text; an LLM sees at most 4000
  characters of it. Items below the region threshold are deleted and only their hashes kept (14 days).
- **No profiling of individuals.** Victims are organisations; `claimed_victim` (from ransomware.live) is masked,
  `victim_disclosure` defaults to `sector_only` and the API shows the masked name only to `regional:review`. No
  person names are extracted; actors are dictionary terms with a published `source_ref`. ransomware.live claims are
  internal corroboration only (`publication_policy` locked to `never`) until legal review.
- **Local LLM, no cross-border transfer.** Classification runs on the platform host (Ollama behind an allowlisting
  proxy); the model's output is post-validated and its summary dropped when it adds countries or indicators that
  are not in the input. Cache 30 days; usage counters hold numbers only.
- **Telegram gate.** Telegram content never reaches any LLM unless `telegram_content_allowed` is on **and** a
  `telegram_legal_ref` is recorded (audited). Stage 2 has no Telegram collector yet.
- **Asset matches** compare reports with the organisation's own verified assets only.
- Retention: incidents 365 d, LLM cache 30 d (table in §5).
Still open before go-live: DA-12 (full Module 8 DPIA section incl. published-report data subjects and local law),
the ransomware.live terms and lawful basis for internal use, and the RIPE IP-to-country terms (refresh stays off).

Module 8, Stage 4 (2026-12-02): reading public Telegram channels (`telegram_web` through the public web preview
`t.me/s/<username>`, no account; optional `telegram_mtproto` through a separate reader account).
- **Owner decision of 2026-12-02 (recorded here and in BACKLOG RG-04/RG-12).** Stage 4 is built and the MTProto
  login is allowed **before** the lawyer answers question L7 (Telegram terms: reading public channels with a
  separate account; analysing Telegram text with an LLM; showing channel content in the UI). The owner accepts
  that risk. The Telegram→LLM gate stays closed: Telegram content reaches no LLM, the local one included, unless
  `telegram_content_allowed` is on **and** a `telegram_legal_ref` is recorded (items get `classify_note =
  telegram_gate`; tested end to end in `test_regional_telegram.py`).
- **Minimisation at the observation boundary.** `app/regional/telegram/observe.py` is the only place a post becomes
  a report. It keeps the channel username (from the source config), message id, date, the text (masked by the sink
  with `redact_text` before storage), the message URL `https://t.me/<username>/<id>`, an attachment flag and the
  sha256 of each attachment's file metadata. Author, signature (`post_author`), `from_id`, forwards (`fwd_from`),
  replies and their authors, comments, reactions, views and member lists are never read; the t.me/s parser removes
  those elements before reading the post. Any other observation field raises an error (tested). Media are not
  downloaded (Stage 5). Groups (megagroups) are refused: only broadcast channels are read.
- **No profiling, no joins, read only.** The MTProto client allows only resolve-username, channel info and history
  requests (login adds the sign-in calls); everything else, including join, send, contacts and participants, is
  refused before it is sent. Invite links need a recorded owner approval and still fail with
  `invite_join_not_implemented`.
- **Secrets.** The api_id/api_hash and the session string are Vault-encrypted integrations. The phone number, the
  login code and the 2FA password are typed by the owner at `make telegram-login` and are never stored, printed,
  logged or audited.
- **Account-ban risk.** Telegram may limit or ban an account that uses the API in ways it considers abusive. The
  reader account is a separate account (a separate SIM is recommended), never the owner's personal one, so a ban
  costs only the reader. The reader stays well inside limits: one client, at most 100 messages per run, runs at
  least 900 s apart, no update stream; a flood wait above 60 s stops the source until Telegram's retry time.
  `telegram_web` remains the default and needs no account.
- Retention as other regional items (180 d). Still open: L7 (lawyer), DA-12.

Module 8, Stage 3 (2026-12-02): publishing incidents to the organisation's Telegram channel through a bot, plus a
daily digest. This is a **disclosure** of processed information to the public, so the defaults are restrictive:
- **Off by default.** `regional_settings.publishing.enabled` is false; only `regional:configure` switches it on
  (audited `regional.settings.publishing`). Switching it on never posts the backlog: only incidents seen afterwards,
  or explicitly approved by an analyst within the 72 h publication window, are posted. While it is off the policy is
  still computed and the review queue works, but nothing is sent (tested).
- **Victim disclosure.** A post never carries the incident title (it may contain the masked victim). It names the
  organisation only when **all** hold: `victim_disclosure = named` (only an analyst with `regional:review` can set
  it), and the incident has a reliability A–B source or at least two independent `source_family` values; otherwise
  it says sector + country. Any summary that contains the claimed victim falls back to the template summary when
  the victim may not be named.
- **No unreviewed LLM text (names, false claims).** A model summary of published text could name an organisation
  that was not captured as `claimed_victim`, repeat a person's name, or present an attacker's claim as fact. So a
  post or digest line that no analyst has approved carries the **template summary**, built only from structured
  fields (category, severity, countries, CVE ids, claim flag, source count) and naming no one. The LLM summary is
  used only after an analyst approves the publication (the review queue shows the exact text first, and the
  analyst can replace it with `edit-summary`), when an analyst wrote the summary, or when an admin opts in with
  `publishing.auto_llm_summary` (default **off**, audited `regional.settings.publishing`). Tested in
  `test_regional_publish.py`.
- **No personal data in posts.** Posts are built from masked incident fields only (`summary_uz`, category, sector,
  country, CVE ids, confidence, source counts) and at most one link: the stored source URL of the best-graded
  source (never an onion, ransomware.live or download URL, never a URL with credentials). URLs, IP addresses and
  domain names in the text are defanged. Contact data and identifiers are masked before storage, so they cannot
  reach a post. Person names are not extracted and the template summary names no one; an LLM summary reaches the
  channel only as described above. Attacker claims are labelled as unverified claims.
- **Human review where the risk is higher.** Telegram-sourced incidents are published only after an analyst
  approves them (never automatically, whatever the settings); attacker claims without corroboration and weakly
  graded sources need review; ransomware.live and onion sources are never published. Every approve, reject and
  summary edit is audited.
- **Separate from alerting.** Posts are logged in `regional_publications` (730 d, the accountability record of
  what was disclosed and when); nothing is written to `alerts` or `notifications`.
- **Secrets.** The bot token is a Vault-encrypted channel secret, loaded with `make load-secrets`; it is never
  returned, logged or audited, and it is masked in URLs and errors (`redact_url`, `sanitize_error`; tested).
- Still open: DA-12, the native-speaker review of the Uzbek wording, a DPO view on publishing claims about named
  organisations (the default is sector + country), and on whether `auto_llm_summary` may ever be switched on.

Module 8, Stage 5 (2026-12-07): image analysis. Images attached to kept reports (Telegram web-preview photos, RSS
enclosures, an article's `og:image`) are fetched, re-encoded without metadata and read with OCR, optionally
described by the local vision model. Images can show people, faces, identity documents and lists of victims, so the
design keeps text, not images, and keeps people's documents away from any model:
- **Off by default, twice.** `regional_settings.media.enabled` and `media.vision_enabled` are false; only
  `regional:configure` switches them (audited `regional.settings.media`), and the media worker runs only when the
  operator starts compose profile `media` (Kubernetes: replicas 0). While off, no image URL is even kept.
- **Lawful basis.** Art. 6(1)(f), the same purpose as the reports themselves; each intake writes a processing
  record `media_analysis` ("analysis of images attached to published threat reports", the platform LIA,
  `default_lia_ref`, `LIA-SENTINEL-001` by default). The LIA
  should mention images explicitly (DA-12).
- **Minimisation.** No image is stored in the database or shown in the UI, and no endpoint serves one: the API
  returns derived fields only (kind, size, masked OCR text, the validated vision fields, a personal-data flag). The
  fetched original is deleted right after decoding; the sanitized PNG (no EXIF/GPS, ICC, XMP or text chunks; tested
  with a generated GPS-tagged JPEG) waits in a quarantine volume only the media worker mounts, and is deleted no
  later than 7 days after the fetch (`regional_media_files`, strict: a legal hold does not extend it; a policy can
  only shorten it). OCR text is masked with `redact_text` before storage, like collected text (at most 4,000
  characters).
- **Identity documents and lists of people.** OCR text is checked for a passport/ID machine-readable zone,
  identity-document field labels (seven languages) and lists of contact data or identifiers. On a hit the PNG is
  deleted at once, `contains_personal_data` is set, the item goes to `needs_review`, its incident is published only
  after an analyst approves it, the masked OCR text is shown to `regional:review` only, and **no LLM ever sees the
  image**. An image whose OCR fails is not sent to any model either (the check could not run). The detector is a
  heuristic that errs towards "personal"; faces or photos of people without text are **not** detected (residual
  risk, below).
- **Telegram images** follow the Stage 4 gate: they reach the vision model only while `telegram_content_allowed`
  is on with a recorded legal reference.
- **Local model only.** The vision step uses the local model on the platform host (no transfer); it receives a
  1024 px copy, never the original, and its answer is validated against the OCR text (organisations and domains
  must appear in it) before it is stored.
- **Security of processing (Art. 32).** Untrusted images are decoded only in the media worker, in a child process
  with memory, CPU, file-size and time limits and no secrets in its environment; decompression bombs, polyglots
  (an image with an archive appended), mismatched magic bytes and oversized files are refused (tested).
- **Residual risks.** (1) A photo of a person (a face, an arrested suspect, a hostage image) without text is kept as
  a sanitized PNG for up to 7 days and, with the vision switch on, may be described by the local model; the
  description is limited to the kind of image, domains, organisations and actors, and is dropped when it names
  something the OCR text does not support. (2) OCR misses (handwriting, low contrast) can let a document through as
  "clean". Mitigations: both switches default off, the 7-day file limit, the derived-only UI. DPO view needed on
  whether the vision switch may be turned on (DA-12).
- Retention: files 7 d (strict), derived rows 180 d and sooner once no item refers to the image (table in §5).
  Still open: DA-12, L7 for Telegram images.

Module 8, Stage 6 (2026-12-03): onion leak-site listings. Some ransomware groups list the organisations they claim
to have attacked only on an onion site. The reader turns those listing pages into unverified claims about
organisations, like the ransomware.live claims of Stage 2. Leak sites exist to publish stolen data, so the design
keeps the stolen data itself out of the platform:
- **Owner decision (BRIEF guardrail-1 amendment).** The owner enters every onion address personally; no address is
  searched for, guessed, seeded or proposed (onion candidates are impossible by DB CHECK). A source needs
  `regional:configure` and a `legal_ref` (audited), is created disabled, and runs only while the operator starts
  compose profile `darkweb` (Kubernetes: replicas 0). Reading is passive: listing pages only; no login, CAPTCHA,
  form, JavaScript, download or link following, and actors are never contacted.
- **Lawful basis.** Art. 6(1)(f), the same purpose as the other regional reports; each run writes a processing
  record `darkweb_watch` ("Network and information security: regional threat intelligence from published
  leak-site listings", the platform LIA, `LIA-SENTINEL-001` by default). The LIA should name leak-site listings
  explicitly (DA-12).
- **Minimisation.** Per listing only the claimed victim (an organisation; masked by `redact_text` and shown only to
  `regional:review` unless the incident's `victim_disclosure` is `named`), the date, the group (the actor the owner
  configured) and a masked snippet in which the victim's name is replaced by `[claimed victim]` are stored. The page
  itself is never stored; no file, archive, image or "proof" sample is ever downloaded (only `text/html` up to
  2 MB is read, tested), no link on the page is read, and the item keeps no URL. E-mail addresses, phone numbers,
  card and identity numbers in a listing are masked before storage (tested with a listing that quotes a contact
  address and a phone number).
- **No LLM, no publication.** Onion content never reaches any model, local or external, and no setting can change
  that (`classify_note = onion_gate`, tested end to end); an image linked to an onion item is never described by the
  vision model. Onion sources are locked to publication policy `never`, and an incident with an onion report is
  never posted. The claims are internal corroboration for analysts only, labelled as unverified claims.
- **Security of processing (Art. 32).** The darkweb worker parses hostile pages without JavaScript, has no route but
  Tor (no internet network, no DNS, no Vault token), and never names the site in errors; onion names never reach a
  DNS resolver anywhere in the platform (THREAT_MODEL AC-18).
- **Residual risks.** (1) A listing may name a person (a sole trader, a doctor, an employee quoted as a contact)
  or describe the stolen data; names are not detected, only contact data and identifiers are masked, so such text
  can stay for 180 days in the masked snippet visible to `regional:read`. Mitigations: listing text is short (the
  snippet is cut to 1000 characters), the victim's name is replaced, and nothing is published or sent to a model.
  (2) The claim may be false (actors exaggerate or list wrong victims): it is stored and shown as an unverified
  claim and is never published. (3) Reading criminal sites may raise local-law questions in the five countries and
  where the platform runs: the lawyer's view is needed before the first source is enabled (the `legal_ref`).
- Retention as other regional items (180 d) and incidents (365 d). Still open: DA-12, the local-law question
  above, the LIA update.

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
| DA-12 | Update this DPIA for Modules 5 and 6 before their build starts | §8.1, §8.2 | DPO, security architect | Before Phase 4/5 |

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
