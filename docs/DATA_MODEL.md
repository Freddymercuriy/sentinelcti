# SentinelCTI — Data Model

Conventions:
- Database: PostgreSQL 16. Timestamps are `timestamptz` in UTC.
- Keys: UUID primary keys (v4, except `iocs`, which use deterministic v5).
- Enums: `text` + CHECK constraints, which are easier to migrate than PG enum types.
- Class column: **P** = public threat data, **I** = internal, **PD** = personal data, **SPD** = sensitive personal data, **S** = secret.
- Every table has `created_at`; mutable tables also have `updated_at`.
- Phases 0–2 (MVP) are specified in full. Later phases are sketched at the end.

## ERD (foundation + MVP)

```mermaid
erDiagram
    users ||--o{ alerts : "assigned to"
    users ||--o{ processing_records : "performed by"
    users ||--o{ exposures : "assigned to"
    assets ||--o{ asset_software : "runs"
    assets ||--o{ vulnerability_matches : "affected by"
    vulnerabilities ||--o{ vulnerability_matches : "matched to"
    assets ||--o{ exposures : "domain of"
    breaches ||--o{ exposures : "exposed in"
    processing_records ||--o{ exposures : "detected by"
    processing_records ||--|| feed_runs : "lawful basis for"
    integrations ||--o| feed_sources : "credentials for"
    feed_sources ||--o{ feed_runs : "executes"
    feed_sources ||--o{ ioc_sightings : "reports"
    iocs ||--o{ ioc_sightings : "seen in"
    alert_rules ||--o{ alerts : "fires"
    assets ||--o{ alerts : "concerns"
    alerts ||--o{ notifications : "delivered as"
    notification_channels ||--o{ notifications : "carries"
    report_definitions ||--o{ reports : "generates"

    iocs {
        uuid id PK "uuid5(type:value)"
        text type "ipv4|ipv6|domain|url|md5|sha1|sha256"
        text value "canonical"
        bytea value_sha256 UK
        text status
        smallint confidence
        timestamptz first_seen
        timestamptz last_seen
        timestamptz expires_at
        jsonb stix "STIX 2.1 indicator"
    }
    ioc_sightings {
        uuid ioc_id PK
        uuid source_id PK
        text source_ref
        int times_seen
        smallint source_confidence
    }
    feed_sources {
        uuid id PK
        text key UK
        char reliability "A-F"
        jsonb cursor
    }
    feed_runs {
        uuid id PK
        uuid source_id FK
        uuid processing_record_id FK "NOT NULL"
        text status
    }
    vulnerabilities {
        text cve_id PK
        numeric cvss_score
        bool kev
        date kev_date_added
    }
    assets {
        uuid id PK
        text type
        text value
        smallint criticality "1-5"
        timestamptz verified_at
        bool monitor_hibp
    }
    exposures {
        uuid id PK
        uuid asset_id FK
        text breach_name FK
        bytea email_hmac
        text email_ciphertext
        text email_masked
        text status
    }
    processing_records {
        uuid id PK
        text check_type
        text lawful_basis "NOT NULL"
        text purpose "NOT NULL"
    }
    alerts {
        uuid id PK
        uuid rule_id FK
        text severity
        smallint risk_score
        text fingerprint
        text status
    }
    audit_log {
        bigint id PK
        text action
        bytea prev_hash
        bytea hash UK
    }
```

## Foundation

### users — I/PD
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| issuer, subject | text NOT NULL | OIDC `iss`/`sub`; UNIQUE (issuer, subject) |
| email, display_name | text | display only (PD) |
| roles | text[] NOT NULL | last-seen mapped roles (`admin`, `analyst`, `viewer`) |
| is_active | bool default true | |
| last_login_at | timestamptz | |

Retention: anonymized 90 days after deactivation. Audit rows keep a display snapshot.

### assets — I
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| type | text CHECK | `domain`, `hostname`, `ipv4`, `ipv6`, `cidr`, `application`, `brand` |
| value | text NOT NULL | canonical form; UNIQUE (type, value) |
| display_name, owner_team | text | |
| criticality | smallint NOT NULL default 3, CHECK 1–5 | drives risk score |
| environment | text CHECK | `prod`, `staging`, `dev`, `corp` |
| internet_facing | bool default false | |
| tags | text[] | |
| verified_at | timestamptz | NULL = unverified, cannot be monitored |
| verification_method | text CHECK | `dns_txt`, `hibp_verified`, `ipam_import`, `registrar_record`, `manual_approval` |
| verified_by | uuid FK users | |
| monitor_hibp, monitor_asm, monitor_brand | bool default false | |

Constraint: `CHECK (NOT monitor_hibp OR (type = 'domain' AND verified_at IS NOT NULL))`.

### asset_software — I
`id`, `asset_id` FK, `vendor`, `product`, `version`, `cpe23`. UNIQUE (asset_id, vendor, product, version); index (vendor, product). Used for CVE matching.

### integrations — S
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| kind | text CHECK | `nvd`, `cisa_kev`, `urlhaus`, `malwarebazaar`, `threatfox`, `otx`, `misp`, `hibp`, `slack`, `smtp`, `webhook`, `syslog_cef`, `splunk_hec`, `keycloak_admin`, `entra`, `okta` |
| name | text UNIQUE | |
| config | jsonb | non-secret settings only |
| secret_ciphertext | text | `vault:vN:…` (Transit) or `local:v1:…` (dev); never returned by the API |
| secret_fingerprint | text | last 4 chars of sha256, for the UI |
| secret_updated_at | timestamptz | |
| enabled | bool | |

### processing_records — I (lawful basis per check)
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| check_type | text CHECK | `feed_ingest`, `hibp_domain_search`, `manual_lookup`, `asm_scan`, `brand_scan`, `leak_watch`, `identity_risk_check`, `report_generation`; Module 8 (migration 0002): `regional_watch`, `darkweb_watch`, `media_analysis` |
| subject_type | text CHECK | `feed_source`, `asset`, `identifier_hmac`, `report` |
| subject_ref | text | minimized: feed key, asset id or HMAC; never a raw identifier |
| lawful_basis | text NOT NULL CHECK | `consent`, `contract`, `legal_obligation`, `vital_interests`, `public_task`, `legitimate_interests` |
| purpose | text NOT NULL, CHECK length ≥ 10 | |
| lia_ref | text | Legitimate Interests Assessment ref |
| consent_ref | text | consent record ref |
| performed_by | uuid FK users NULL | NULL = system |
| performed_by_system | text | e.g. `scheduler` |
| started_at, finished_at | timestamptz | |
| outcome | text CHECK | `running`, `success`, `partial`, `failed` |
| result_summary | jsonb | counts only, no personal data |
| retention_until | timestamptz NOT NULL | |

Constraints:
- `CHECK (lawful_basis <> 'legitimate_interests' OR lia_ref IS NOT NULL)`
- `CHECK (lawful_basis <> 'consent' OR consent_ref IS NOT NULL)`
- `CHECK (performed_by IS NOT NULL OR performed_by_system IS NOT NULL)`

### retention_policies — I
`data_class` PK, `retention_days`, `action` (`delete` | `anonymize`), `legal_hold` bool, `updated_by`, `updated_at`.

| data_class | Default |
|---|---|
| iocs_expired | 180 d after expiry |
| feed_runs | 180 d |
| exposures_closed | 365 d after closure |
| alerts_closed | 395 d |
| notifications | 90 d |
| reports | 90 d |
| processing_records | 3 y |
| audit_log | 1 y hot + archive (7 y) |
| regional_items | 180 d (Module 8; `retention_until` is set at insert, the purge also applies a later, shorter policy) |
| regional_tombstones | 14 d |
| regional_incidents | 365 d (Module 8, Stage 2) |
| llm_cache | 30 d (Module 8, Stage 2) |
| regional_publications | 730 d (Module 8, Stage 3: the log of what was posted to the Telegram channel) |
| regional_media_files | 7 d (Module 8, Stage 5: quarantined image files; strict: a legal hold does not extend it, a policy can only shorten it) |
| regional_media_derived | 180 d (Module 8, Stage 5: what was derived from an image; deleted sooner once no item refers to the image) |

The `processing_records` purge skips records that `regional_items` still reference (the FK is NOT NULL).

### audit_log — I/PD (insert-only)
| Column | Type | Notes |
|---|---|---|
| id | bigint identity PK | |
| ts | timestamptz NOT NULL default `clock_timestamp()` | |
| actor_type | text CHECK | `user`, `service`, `system` |
| actor_id, actor_display | text | user id or client id; display snapshot |
| action | text NOT NULL | e.g. `auth.login`, `exposure.transition`, `integration.secret.set` |
| target_type, target_id | text | |
| outcome | text CHECK | `success`, `denied`, `error` |
| ip | inet | PD |
| user_agent | text | truncated to 256 chars |
| request_id | text | |
| details | jsonb | never secrets; PII minimized |
| prev_hash, hash | bytea NOT NULL | `hash` UNIQUE; computed by trigger |

Triggers:
- BEFORE INSERT: takes `pg_advisory_xact_lock`, reads the last hash, then sets `hash = sha256(prev_hash ‖ canonical row)`.
- BEFORE UPDATE OR DELETE: raises an exception.
- BEFORE TRUNCATE: raises an exception.

The app role has INSERT and SELECT only. In prod the table is partitioned monthly.

Indexes: (ts), (target_type, target_id), (actor_id, ts).

### event_outbox — I
`id` bigint identity, `event_type`, `entity_type`, `entity_id`, `payload` jsonb, `created_at`, `processed_at` NULL, `attempts`, `last_error`. Partial index on `id WHERE processed_at IS NULL`.

## Module 1 — Threat feeds

### feed_sources — I
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| key | text UNIQUE, CHECK `^[a-z0-9][a-z0-9_]{0,47}$` | the source; built-in feeds: `nvd`, `cisa_kev`, `urlhaus`, `malwarebazaar`, `threatfox`, `otx`, `misp` |
| name | text | |
| connector | text NOT NULL CHECK | the implementation; one connector serves many sources. Built-in feeds use `connector = key`; Module 8 adds `rss`, `html`, `gdelt`, `ransomwarelive`, `telegram_web`, `telegram_mtproto`, `onion` (migration 0002) |
| module | text CHECK, default `intel` | `intel` or `regional` |
| config | jsonb NOT NULL, default `{}` | non-secret connector settings (URL, channel, query), validated per connector; secrets stay in `integrations` |
| enabled | bool | |
| reliability | char(1) CHECK A–F | Admiralty source grade |
| default_confidence | smallint 0–100 | |
| interval_seconds | int | |
| integration_id | uuid FK NULL | API key holder |
| cursor | jsonb | incremental state |
| default_tlp | text CHECK | `clear`, `green`, `amber`, `amber+strict`, `red` |
| lawful_basis, purpose, lia_ref | text | copied into each run's processing record |
| last_run_at, last_success_at | timestamptz | |
| consecutive_failures | int | |
| next_run_at | timestamptz NULL | "not before" (migration 0004): set when a run fails with a known retry time (a Telegram flood wait); the scheduler skips the source until then; a successful run clears it |

Each source has its own cursor, schedule, runs, processing records and advisory lock (the lock key is the first 8 bytes of `sha256("sentinel:feed-source:" + key)` as a signed int8). Runs of `module = 'regional'` sources record `check_type = 'regional_watch'`, except `onion` sources (Module 8 Stage 6), which record `darkweb_watch`.

### feed_runs — I
`id`, `source_id` FK, `processing_record_id` FK **NOT NULL**, `trigger` (`schedule` | `manual`), `triggered_by` NULL, `started_at`, `finished_at`, `status` (`running` | `success` | `partial` | `failed`), counters (`fetched`, `created`, `updated`, `rejected`, `allowlisted`), `error` (sanitized, ≤ 2 KB).

### iocs — P
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | `uuid5(NS_SENTINEL, type + ':' + value)` |
| type | text CHECK | `ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha1`, `sha256` |
| value | text NOT NULL, ≤ 2048 | canonical form |
| value_sha256 | bytea NOT NULL | UNIQUE (type, value_sha256); B-tree-safe for long URLs |
| status | text CHECK | `active`, `expired`, `allowlisted`, `false_positive` |
| confidence | smallint 0–100 | effective (after decay) |
| base_confidence | smallint | before decay |
| first_seen, last_seen, expires_at | timestamptz | |
| ttl_seconds | int | |
| tlp | text | |
| threat_types | text[] | e.g. `botnet_cc`, `payload_delivery`, `phishing` |
| malware_families | text[] | |
| attack_techniques | text[] | validated technique ids |
| tags | text[] | analyst and system tags |
| source_count | smallint | |
| stix | jsonb | STIX 2.1 Indicator (+ SCO) |
| attributes | jsonb | minimized extras (sibling hashes, file type, ASN) |

Indexes: GIN(tags), GIN(attack_techniques), (status, expires_at), (last_seen DESC), GIN(value gin_trgm_ops) for the PG search fallback.

### ioc_sightings — P
PK (ioc_id, source_id). `source_ref` (the feed's own id), `first_seen`, `last_seen`, `times_seen`, `source_confidence`, `context` jsonb (threat type, malware, reference URL). Reporter handles and submitter names are dropped.

### allowlist_entries — I
`id`, `type` (`ipv4`, `ipv6`, `cidr`, `domain`, `domain_suffix`, `url_prefix`, `sha256`, …), `value`, `reason` NOT NULL, `created_by`, `expires_at` NULL. UNIQUE (type, value). Applied at ingest and retroactively.

### vulnerabilities — P
| Column | Type | Notes |
|---|---|---|
| cve_id | text PK | CHECK `^CVE-\d{4}-\d{4,}$` |
| published, last_modified | timestamptz | |
| description | text | English |
| cvss_version, cvss_score, cvss_vector, cvss_severity | text / numeric(3,1) | best available version: 4.0 → 3.1 → 3.0 |
| cwe_ids | text[] | |
| cpe_criteria | jsonb | compact vulnerable CPE matches + version ranges |
| reference_urls | jsonb | ≤ 20 |
| kev | bool default false | |
| kev_date_added, kev_due_date | date | |
| kev_ransomware | text | `Known` / `Unknown` |
| kev_required_action, kev_vendor, kev_product | text | |
| stix | jsonb | STIX Vulnerability SDO |

Indexes: (kev, kev_date_added DESC), (last_modified DESC), (cvss_score DESC).

### vulnerability_matches — I
`id`, `cve_id` FK, `asset_id` FK, `match_type` (`cpe` | `vendor_product` | `manual`), `matched_on`, `status` (`open` | `mitigated` | `accepted_risk` | `false_positive`), `first_matched_at`. UNIQUE (cve_id, asset_id).

### attack_techniques — P
`id` text PK (`T1566`, `T1566.001`), `name`, `tactics` text[], `is_subtechnique`, `deprecated`, `url`, `attack_version`.

## Module 2 — Breach exposure

### breaches — P (HIBP catalog)
`name` PK, `title`, `domain`, `breach_date`, `added_date`, `modified_date`, `pwn_count`, `data_classes` text[], flags (`is_verified`, `is_fabricated`, `is_sensitive`, `is_retired`, `is_spam_list`, `is_malware`, `is_stealer_log`), `description_sanitized`.

### exposures — PD/SPD
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| asset_id | uuid FK NOT NULL | the verified domain |
| breach_name | text FK NOT NULL | |
| email_hmac | bytea NOT NULL | HMAC-SHA256(k_index, lowercase email); UNIQUE (email_hmac, breach_name) |
| email_ciphertext | text NOT NULL | AES-256-GCM (PD) |
| email_masked | text NOT NULL | `j***@example.com` |
| sensitive | bool | copy of `breaches.is_sensitive` (SPD), drives access control |
| severity, risk_score, score_breakdown | text / smallint / jsonb | |
| status | text CHECK | see state machine |
| assignee_id | uuid FK NULL | |
| reset_provider, reset_ref | text | provider name + external reference |
| reset_requested_at, reset_completed_at | timestamptz | |
| accepted_until | timestamptz | required for `accepted_risk` |
| detected_by_record_id | uuid FK processing_records NOT NULL | |
| first_detected_at, closed_at | timestamptz | |

State machine; every transition is audited:
```
new             → triaged | false_positive
triaged         → reset_requested | accepted_risk (Admin) | false_positive
reset_requested → reset_completed | triaged (provider failure)
reset_completed → closed
accepted_risk   → triaged (on expiry) | closed
false_positive  → triaged (Admin reopen)
```

## Module 7 — Alerting and reporting

### alert_rules — I
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| name | text UNIQUE | |
| description | text | |
| enabled | bool | |
| event_type | text CHECK | `ioc.created`, `ioc.asset_match`, `vuln.created`, `vuln.kev_added`, `vuln.asset_match`, `exposure.detected`, `feed.failed` |
| conditions | jsonb | `{"all"\|"any"\|"not": [...]}`; leaf `{field, op, value}`; validated against the field registry |
| severity_floor, severity_override | text NULL | |
| attack_techniques | text[] | added to fired alerts |
| channel_ids | uuid[] | |
| dedup_window_seconds | int default 86400 | |
| version | int | optimistic locking |
| created_by, updated_by | uuid FK | |

Field registry, by event type:
- `ioc.*`: `ioc.type`, `ioc.confidence`, `ioc.sources`, `ioc.tags`, `ioc.threat_types`, `ioc.malware_families`, `ioc.tlp`
- `vuln.*`: `cve.cvss`, `cve.severity`, `cve.kev`, `cve.ransomware`, `cve.vendor`, `cve.product`, `cve.cwe`
- `exposure.*`: `breach.data_classes`, `breach.is_sensitive`, `breach.is_verified`, `breach.is_stealer_log`, `breach.added_days_ago`
- Common: `asset.criticality`, `asset.environment`, `asset.internet_facing`, `asset.tags`, `risk_score`, `severity`

Operators: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`, `starts_with`, `exists`.

### alerts — I (references PD only by id/masked form)
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| rule_id | uuid FK NULL | NULL for built-in system alerts |
| event_type | text | |
| title | text ≤ 300 | |
| summary | text | |
| severity | text CHECK | `info`, `low`, `medium`, `high`, `critical` |
| risk_score, score_breakdown | smallint 0–100 / jsonb | |
| cvss_score | numeric(3,1) NULL | |
| asset_id, asset_criticality | uuid FK NULL / smallint | criticality is a snapshot |
| entity_type, entity_id | text | `ioc`, `vulnerability`, `exposure`, `feed_run` |
| fingerprint | text NOT NULL | sha256(rule ‖ entity key) |
| status | text CHECK | `new`, `acknowledged`, `in_progress`, `resolved`, `false_positive`, `suppressed` |
| assignee_id | uuid FK NULL | |
| attack_techniques, tags | text[] | |
| evidence | jsonb | minimized; exposure alerts carry exposure id + masked email only |
| occurrences | int default 1 | |
| first_seen_at, last_seen_at, resolved_at | timestamptz | |

Indexes:
- UNIQUE (fingerprint) WHERE status IN (`new`, `acknowledged`, `in_progress`): dedup.
- (status, severity, created_at DESC)
- GIN(attack_techniques)

### notification_channels — I/S
`id`, `type` (`slack`, `email`, `webhook`, `syslog_cef`, `splunk_hec`, `telegram`), `name` UNIQUE, `enabled`, `min_severity`, `config` jsonb (non-secret: recipients, host, port, protocol; telegram: `chat_id` and `regional_feed`), `secret_ciphertext` (webhook URL, HMAC key, SMTP password, HEC token, Telegram bot token).

### notifications — I
`id`, `alert_id` FK, `channel_id` FK, `status` (`pending`, `sent`, `retrying`, `failed`, `dead`), `attempts`, `next_attempt_at`, `last_error` (sanitized, ≤ 1 KB), `sent_at`. UNIQUE (alert_id, channel_id).

### report_definitions — I
`id`, `name`, `report_type` (`executive_summary`, `alert_digest`, `ioc_digest`, `kev_exposure`, `breach_exposure`), `format` (`pdf` | `csv`), `schedule_cron`, `timezone`, `filters` jsonb, `recipient_channel_ids` uuid[], `enabled`, `last_run_at`, `next_run_at`, `created_by`.

### reports — I
`id`, `definition_id` FK NULL (NULL = ad hoc), `report_type`, `format`, `status` (`pending`, `done`, `failed`), `storage_key`, `sha256`, `size_bytes`, `period_start`, `period_end`, `generated_by` NULL, `created_at`, `expires_at`.

## Module 8 — Central Asia threat feed (Stage 1, migration 0002; Stage 2, 0003; Stage 4, 0004; Stage 3, 0005; Stage 5, 0006)

Published threat information about UZ, KZ, KG, TJ and TM, from admin-approved sources only. Country columns are
`text[]` with CHECK `<@ ARRAY['UZ','KZ','KG','TJ','TM']`. `legal_ref` columns: 2–64 chars,
`^[A-Za-z0-9][A-Za-z0-9 ._:/#()-]*$`.

### regional_source_profiles — I
1:1 with a `feed_sources` row of `module = 'regional'`; created only when an admin creates or approves a source.

| Column | Type | Notes |
|---|---|---|
| source_id | uuid PK, FK feed_sources ON DELETE CASCADE | |
| source_type | text CHECK | `cert`, `regulator`, `vendor_research`, `news`, `regional_media`, `aggregator`, `telegram_channel`, `onion_site` |
| country_focus | text[] | empty = whole region or global |
| language | text NULL | BCP 47-style tag |
| publication_policy | text CHECK | `auto`, `auto_labeled`, `review`, `never`; defaults from `regional_settings` by reliability |
| legal_ref | text NOT NULL CHECK | the approval reference |
| approved_by | uuid FK users NOT NULL | |
| approved_at | timestamptz NOT NULL | |
| source_family | text 1–64 | groups sources of one publisher (web host without `www.`, `telegram:<channel>`) for corroboration |
| attribution, notes | text NULL | notes ≤ 500 |

### regional_source_candidates — P
Verified proposals (29 seeded). Approval creates the source and its profile.

`id`, `key` UNIQUE (source key pattern), `name`, `url`, `connector` CHECK (regional connectors), `source_type`,
`country_focus`, `language`, `suggested_reliability` A–F, `evidence_url` NULL, `rationale` ≤ 500, `status`
(`proposed`, `approved`, `rejected`), `decided_by` FK users ON DELETE SET NULL, `decided_at`, `decision_note` ≤ 500,
`source_id` FK feed_sources ON DELETE SET NULL. CHECKs: `status <> 'approved' OR source_id IS NOT NULL`;
`connector <> 'onion'` (onion sources are never proposed).

### regional_dictionary_terms — P
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | seeded terms use stable uuid5 ids |
| kind | text CHECK | `country`, `city`, `tld`, `org`, `actor`, `campaign`, `keyword` |
| value | text 1–200 | as entered |
| normalized | text 1–200 | folded (apostrophes, NFKC, casefold, Cyrillic→Latin); TLDs and domains in punycode |
| country | text NULL CHECK | NULL = region-wide |
| lang, script | text NULL | script `latn` or `cyrl` |
| weight | smallint 1–100 | contribution to the country score |
| sector | text NULL | |
| aliases | text[] | other spellings |
| enabled | bool | |
| source_ref | text NULL | required for `actor` and `campaign` (CHECK `sourced_terms_need_source_ref`) |
| created_by | uuid FK users NULL | |

UNIQUE (kind, normalized, country) NULLS NOT DISTINCT. Index (kind, enabled).

### regional_items — P (masked)
One collected report. `title`, `snippet`, `canonical_url` and `external_id` are masked by `app.core.redact` before
insert; raw text is never stored.

| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| source_id | uuid FK feed_sources ON DELETE CASCADE | |
| run_id | uuid FK feed_runs NULL, ON DELETE SET NULL | `feed_runs` are purged sooner than items |
| external_id | text NULL | masked, ≤ 512 |
| canonical_url | text NULL | http(s), tracking parameters removed, masked |
| url_sha256, content_sha256 | char(64) hex CHECK | content = sha256 of casefolded `title\nsnippet` |
| title, snippet | text ≤ 500, ≤ 1000 | cut on word boundaries |
| language | text NULL | |
| published_at, fetched_at, last_seen_at | timestamptz | a re-sighting moves `last_seen_at` only |
| simhash | bigint NULL | Stage 2 |
| status | text CHECK | `new` → `relevant` / `needs_review` (or deleted + tombstoned); `relevant` → `published` when a post or update of its incident is sent (emits `regional.item_published`, ids only; a digest marks nothing); `relevant` / `needs_review` → `rejected` when an analyst reviews the incident as irrelevant (migration 0003; stage-1 placeholder values were mapped back to `new`) |
| region_hits | jsonb | Stage 2: matcher output |
| countries, sectors, actors, cves | text[] | Stage 2 |
| category | text NULL CHECK | `ransomware`, `data_leak`, `phishing_fraud`, `ddos_hacktivism`, `defacement`, `apt_espionage`, `malware_campaign`, `vulnerability`, `access_sale`, `other` |
| severity | text NULL CHECK | alert severities |
| is_claim, confidence (0–100), summary_uz (≤ 1200), classifier | | Stage 2+ |
| contains_personal_data | bool | something was masked |
| redaction_counts | jsonb | count per placeholder category, never values |
| incident_id | uuid NULL FK regional_incidents ON DELETE SET NULL | set for every `relevant` / `needs_review` item (Stage 2) |
| claimed_victim | text NULL | masked organisation name from a structured claim source (ransomware.live); never a person |
| iocs | jsonb array | defanged indicators found in the text, `{type, value}` (refanged, canonical) |
| mentions | jsonb array | plain hosts/IPs named in the text (e.g. a victim's site); never sent to the indicator store |
| classify_note | text NULL | reason code when the LLM was not used or disagreed (`llm_disabled`, `llm_timeout`, `llm_not_relevant`, `telegram_gate`, ...) |
| has_media | bool NOT NULL default false | migration 0004: the post had attachments (Telegram). Files are never downloaded; Stage 5 fetches `telegram_web` photos only while image analysis is on |
| media_sha256 | text[] NOT NULL default `{}`, CHECK cardinality ≤ 10 | migration 0004: sha256 of each attachment's file metadata (kind, Telegram file id, DC, size, MIME type; not the rotating `file_reference`) from `telegram_mtproto`; no media bytes. Stage 5 also adds the content sha256 of an analysed image that was already known (a link to `regional_media`) |
| media_urls | text[] NOT NULL default `{}`, CHECK cardinality ≤ 4 | migration 0006: image URLs waiting for the media worker (`telegram_web` CDN photos, `rss` enclosures, `html` `og:image` on the source's hosts); set only while image analysis is on, emptied when the intake claims them or analysis is off |
| processing_record_id | uuid FK processing_records NOT NULL | |
| retention_until | timestamptz NULL | from the `regional_items` policy |

Unique partial indexes: (source_id, external_id) WHERE external_id IS NOT NULL; (source_id, url_sha256) WHERE
url_sha256 IS NOT NULL. Indexes: (status, fetched_at), (fetched_at, id) for keyset pages, (published_at), GIN
(countries), (retention_until).

### regional_incidents — P (masked) (Stage 2, migration 0003)
A cluster of items about one event. Retention class `regional_incidents`, 365 d (`retention_until` moves with
`last_seen_at`); purging an incident sets its items' `incident_id` to NULL.

| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| title | text ≤ 500 | the first item's masked title, or `CISA KEV: <CVE> (<name>)` |
| category, severity | text CHECK | as `regional_items`; severity = max of the items |
| countries, sectors, actors, cves | text[] | unions of the items (GIN on countries and cves) |
| iocs, mentions | jsonb arrays | unions (GIN `jsonb_path_ops` on iocs) |
| claimed_victim | text NULL ≤ 300 | masked; shown by the API only to `regional:review` or with `victim_disclosure='named'` |
| victim_key | char(64) NULL hex | SHA-256 of the normalised masked victim (clustering only) |
| victim_disclosure | text CHECK | `sector_only` (default) or `named` |
| confidence | numeric(4,3) 0..1 | noisy-OR over the best item per independent `source_family` |
| confidence_breakdown | jsonb array | per family: `family`, `source_key`, `reliability`, `p` (Admiralty probability) |
| source_count, independent_source_count | int CHECK | independent ≤ total |
| is_claim | bool | true while every item is a claim |
| global_critical | bool | created from `vuln.kev_added` |
| review_status | text CHECK | `unreviewed` (default), `relevant`, `irrelevant`; `review_note` ≤ 500, `reviewed_by` FK users SET NULL, `reviewed_at` |
| summary_uz | text NULL ≤ 1200 | Uzbek (Latin) summary; `summary_source` `llm` / `template` / `analyst` / NULL |
| first_seen_at, last_seen_at, retention_until, created_at, updated_at | timestamptz | |

Indexes: (last_seen_at, id) for keyset pages, (review_status, last_seen_at), category, severity, GIN countries,
GIN cves, GIN iocs, (victim_key, last_seen_at), retention_until; `regional_items` gains (incident_id) and
(url_sha256).

### llm_cache — I (Stage 2)
`key` char(64) PK = sha256(prompt version | provider | model | masked input), `result` jsonb (the validated model
output and token counts, no input text), `created_at`, `expires_at` (30 d). Retention class `llm_cache`, 30 d.

### llm_usage_daily — I (Stage 2)
PK (`day` date UTC, `provider`, `model`); `calls`, `prompt_tokens`, `output_tokens`, `errors`, `cache_hits`
counters (CHECK ≥ 0), incremented by upsert. The daily cap counts `calls` of the current UTC day.

### Other Stage 2 changes (migration 0003)
- `feed_runs.stats` jsonb: connector counters of a run (`requests`, `not_modified`, `robots_disallowed`, `skipped_old`, `over_cap`, ...).
- `regional_dictionary_terms.category` text NULL CHECK: incident category of a `keyword` term (required for
  keywords, NULL for other kinds); seeded multilingual keyword terms. Keywords never count toward the region score.
- `integrations.kind` gains `ransomwarelive`.
- Retention policies `regional_incidents` 365 d and `llm_cache` 30 d, with purge branches.
- Alert event type `regional.asset_match` (entity `regional_incident`).

### Stage 4 changes (migration 0004, Telegram reading)
- `integrations.kind` gains `telegram_mtproto` (secret: JSON `{api_id, api_hash}`, from `TELEGRAM_API_ID`/`TELEGRAM_API_HASH` via `make load-secrets`) and `telegram_session` (secret: the Telethon StringSession written by `make telegram-login`; config: the reader account's first name and the login time only). Both are Vault-encrypted and never returned by the API.
- `feed_sources.next_run_at`, `regional_items.has_media`, `regional_items.media_sha256` (see above).
- A Telegram item keeps only: the channel username (from the source config), message id, date, masked text, the message URL `https://t.me/<username>/<id>`, `has_media` and `media_sha256`. Authors, signatures, forwards, replies, reactions, views, comments and member lists are never read. Telegram sources use `source_type = 'telegram_channel'`, `source_family = 'telegram:<username>'` and default to `publication_policy = 'review'`.
- The downgrade drops the three columns and deletes both Telegram integrations.

### Stage 3 changes (migration 0005, publishing)
- `notification_channels.type` gains `telegram`. Config `{chat_id, regional_feed}` (`extra` keys refused): `chat_id`
  is a channel `@username` or its `-100…` id; `regional_feed: true` marks the channel that receives Module 8 posts
  and digests (an alert-only Telegram channel leaves it false). The bot token is the Vault-encrypted channel secret.
- `regional_settings.publishing` jsonb, default `{"enabled": false}`; switching it on (only through
  `PUT /regional/settings/publishing`) records `enabled_at`, and only incidents seen from then on are posted. The
  same endpoint sets `auto_llm_summary` (a missing key means false): LLM summaries in posts no analyst approved.
- `regional_incidents` gains `publish_decision` (NULL until evaluated, then `auto`, `auto_labeled`, `review` or
  `never`, recomputed every minute for incidents seen in the last 72 h), `publish_review` (NULL, `approved`,
  `rejected`), `publish_review_note` ≤ 500, `publish_reviewed_by` (FK users SET NULL), `publish_reviewed_at`, and
  the index (publish_decision, last_seen_at) for the review queue.
- Retention class `regional_publications`, 730 d, with a purge branch on `created_at`.
- The downgrade drops the table and columns, deletes the retention row and every `telegram` channel, then restores
  the previous CHECK constraints.

### Stage 5 changes (migration 0006, image analysis)
- `regional_settings.media` jsonb, default `{"enabled": false, "vision_enabled": false}`; switched only through
  `PUT /regional/settings/media` (audited). The existing row gets the default, never `true`.
- `regional_items.media_urls` (see above) and the new table `regional_media`.
- Retention classes `regional_media_files` (7 d, strict) and `regional_media_derived` (180 d). `purge_expired`
  drops due files (their rows keep the derived fields) and expired or orphaned rows; the media worker's own purge
  (every 15 minutes) deletes each file before its deadline and sweeps files no row refers to.
- Incidents with a personal-data image are capped at `review` for publication (no column; computed by the sender).
- The downgrade drops the table, the column, the check and the two retention rows, then restores the previous
  CHECK; files left on the quarantine volume are removed by deleting the volume.

### regional_media — P (masked) (Stage 5, migration 0006)
What was derived from one image attached to one or more reports. The image is not stored in the database; a
metadata-free PNG copy may sit on the media worker's quarantine volume until `stored_until`. Nothing serves it.

| Column | Type | Notes |
|---|---|---|
| sha256 | char(64) PK, CHECK hex | sha256 of the fetched bytes (dedupe key) |
| item_id | uuid NULL FK `regional_items` ON DELETE SET NULL | the first item; others link through `regional_items.media_sha256` |
| mime | text CHECK | `image/jpeg`, `image/png`, `image/webp` (Content-Type and magic bytes agreed) |
| width, height | int NULL, CHECK > 0 | from the sandboxed decoder |
| stored_path | text NULL, CHECK `^[a-z]+/[0-9a-f]{64}[.][a-z]{3,4}$` | relative to the quarantine root (`incoming/…` until decoded, then `png/…`); NULL once deleted |
| stored_until | timestamptz NULL, CHECK set while `stored_path` is | intake time + the `regional_media_files` policy (7 d at most) |
| ocr_text | text NULL ≤ 4000 | Tesseract output masked with `redact_text` |
| ocr_langs | text NULL | `rus+eng+uzb+uzb_cyrl+kaz+kir+tgk` |
| image_kind | text NULL CHECK | `screenshot_leak_claim`, `defacement`, `phishing_page`, `document`, `chart`, `other` (vision answer) |
| vision | jsonb NULL, CHECK object | validated vision answer: `description_uz` (≤ 300), `visible_domains`, `visible_orgs`, `visible_actors`, `model`, prompt version |
| contains_personal_data | bool NOT NULL default false, CHECK true ⇒ `stored_path` NULL | an ID document, MRZ or people list was found by OCR: file deleted, never sent to an LLM |
| status | text CHECK default `queued` | `queued`, `processing`, `done`, `rejected` (refused by the decoder), `failed` |
| note | text NULL ≤ 64 | reason code (`decode_decompression_bomb`, `ocr_timeout`, `mrz`, `telegram_gate`, `llm_disabled`, …) |
| created_at, updated_at | timestamptz | |

Indexes: (item_id), (status, updated_at), (stored_until) WHERE stored_path IS NOT NULL, (created_at).

### regional_publications — I (Stage 3, migration 0005)
The publication log: one row per Telegram post, update (a reply to the post) or daily digest. It holds no post
text, only what is needed to deliver, retry and audit; the text is rendered at send time from the masked incident.

| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| incident_id | uuid NULL FK `regional_incidents` ON DELETE SET NULL | NULL for digests, and after the incident is purged |
| channel_id | uuid NULL FK `notification_channels` ON DELETE SET NULL | the log outlives a deleted channel |
| kind | text CHECK | `post`, `update`, `digest` |
| status | text CHECK | `pending` (default), `sent`, `retrying`, `failed`, `dead` |
| decision | text NULL CHECK | the policy decision used when it was rendered (`auto`, `auto_labeled`, `review`) |
| attempts | int CHECK ≥ 0 | a 429 counts as an attempt |
| next_attempt_at, sent_at | timestamptz NULL | backoff as in `notifications`; 429 waits `retry_after` |
| telegram_message_id | bigint NULL | from `sendMessage` |
| reply_to_message_id | bigint NULL | the post an `update` replies to (CHECK: required for `update`) |
| last_error | text NULL ≤ 500 | sanitized; never contains the bot token |
| digest_date | date NULL | the local date of a digest (CHECK: set exactly when `kind = 'digest'`) |
| snapshot | jsonb object | post/update: severity, claim flag, source counts and CVEs when sent (to detect a significant change); digest: `incident_ids` |
| created_at, updated_at | timestamptz | |

Indexes: UNIQUE (incident_id, channel_id) WHERE `kind = 'post'` (one post per incident and channel), UNIQUE
(channel_id, digest_date) WHERE `kind = 'digest'` (one digest per day), (status, next_attempt_at) for due rows,
(created_at, id) for keyset pages, (incident_id). Nothing is written to `alerts` or `notifications`.

### regional_item_tombstones — I
Hashes of items that were not relevant, so they are not processed again (Stage 2 writes them). `id` bigint
identity PK, `source_id` FK ON DELETE CASCADE, `url_sha256` NULL, `content_sha256`, `seen_at`. No text. Indexes
(source_id, url_sha256), (content_sha256), (seen_at). Retention 14 d.

### regional_settings — I
Single row, CHECK `id = 1`. `publication_policy_by_reliability` jsonb (default A/B `auto`, C/D `auto_labeled`,
E/F `review`), `thresholds` jsonb (`immediate_min_severity` `high`, `region_min_score` 40), `digest` jsonb (`09:00`,
`Asia/Tashkent`, enabled), `global_critical_enabled` bool, `llm` jsonb (`enabled` false, `telegram_content_allowed`
false, `daily_budget_usd` 0, `telegram_legal_ref` once allowed), `updated_by`, `updated_at`. Stage 2 adds
`thresholds.region_borderline_score` (default half of `region_min_score`) and `llm.provider` (`ollama`),
`llm.model` (NULL = `SENTINEL_REGIONAL_LLM_MODEL`) and `llm.max_daily_calls` (default 500, 1-20000). Stage 3 adds
`publishing` (`enabled` false by default, `enabled_at` when last switched on, `auto_llm_summary` false by default).
Stage 5 adds `media` (`enabled` false, `vision_enabled` false; the vision step also needs `llm.enabled`).

### ip_country_ranges — P
RIPE NCC delegated-extended ranges for the five countries only. `cidr` cidr PK, `country` CHECK, `source_date`
date. GiST index (`inet_ops`) for `cidr >>= ip` lookups. Filled by `sentinel.regional.refresh_ip_country`, which
is not scheduled and runs only with `SENTINEL_REGIONAL_IPCOUNTRY_ENABLED=true`.

## OpenSearch index `sentinel-iocs-v1`
| Field | Mapping |
|---|---|
| id, type, status, tlp | keyword |
| value | keyword + `text` sub-field (edge n-gram analyzer) |
| confidence | short |
| tags, sources, threat_types, malware_families, attack_techniques | keyword |
| first_seen, last_seen, expires_at | date |

The index is derived from PG through the outbox. Index versioning and aliases (`sentinel-iocs` → `-v1`) allow zero-downtime reindex.

## Later phases (shape only)

M3 Brand:
- `brand_terms`
- `lookalike_domains`: candidate, algorithm, registered, dns snapshot, first_seen, risk
- `ct_events`
- `takedown_tickets`: state machine, provider, external ref, evidence

M4 ASM:
- `asm_scans`, with `processing_record_id`
- `asm_services`: asset, ip, port, proto, product, version, cert_not_after, first/last seen
- `asm_changes`: new_port, closed_port, new_service, cert_expiring, cert_expired

Shodan/Censys queries are generated only from verified CIDRs and domains.

M5 Leaks:
- `leak_sources`: approved_by, legal sign-off ref
- `watch_terms`
- `leak_hits`: redacted snippet, `review_status`, reviewer

An alert is created only after human escalation.

M6 Identity risk:
- `identity_checks`: identifier_type, identifier_hmac, `consent_ref` NOT NULL, service, risk_score, reason_codes, decision, minimized signals, `retention_until` ≤ 30 d
- Velocity counters live in Redis only, with TTL.
- There is no API that searches by identifier.
