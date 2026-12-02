# SentinelCTI REST API v1 contract

This contract is shared by the backend modules and the web UI. Foundation endpoints are implemented; module endpoints must match these paths and shapes. Any deviation must be reported.

## Conventions
- Paths: `/api/v1/...`, auth at `/api/auth/...`, health at `/api/health/...`.
- Format: JSON bodies only. Timestamps are ISO-8601 UTC. IDs are UUID strings unless noted (`cve_id`, technique ids, breach `name`).
- Browser auth: an HttpOnly session cookie. Unsafe methods (POST, PUT, PATCH, DELETE) must send `X-CSRF-Token`, taken from `GET /api/auth/me` → `csrf_token`. The browser's same-origin `Origin` header is enforced.
- Machine auth: `Authorization: Bearer <token>` from a registered service client. The role `service_reader` has only `iocs:read`, `iocs:export` and `alerts:read`.
- Errors: `{"error": {"code", "message", "request_id", "details"?}}`.
  - 401 `unauthenticated`: the UI redirects to `/api/auth/login?return_to=<path>`.
  - 403 `forbidden` or `csrf_failed`.
  - 404 `not_found`.
  - 409 `conflict`.
  - 422 `validation_error`, with `details` = `[{loc, msg, type}]`.
  - 429 `rate_limited`, with a `Retry-After` header.
- Lists: `{"items": [...], "next_cursor": str | null}`. Pass `?limit=` (1–200, default 50) and `?cursor=`.
- Permissions: each route lists its permission. The UI hides actions not in `/api/auth/me` → `permissions`.
- Route order: in routers, static paths (`/stats`, `/export`, `/check`, `/schema`, `/test`, `/domains`, `/bulk-reset`) are declared before `/{id}`.

## Foundation (implemented)

### Auth
| Method & path | Response |
|---|---|
| `GET /api/auth/login?return_to=/path` | 302 to the IdP (OIDC code + PKCE) |
| `GET /api/auth/callback` | 302 to `return_to`; sets the session cookie |
| `GET /api/auth/me` | `{user: {id, kind, display_name, email}, roles: [str], permissions: [str], csrf_token, session_expires_at, idle_timeout_seconds}` |
| `POST /api/auth/logout` | `{logout_url: str \| null}`; the UI then navigates to `logout_url` or `/` |

### Health
`GET /api/health/live` → `{status}`. `GET /api/health/ready` → `{status, checks: {database, redis}}` (503 when degraded).

### Assets — read: `assets:read`, write: `assets:write`
- `GET /assets?type=&q=&verified=&limit=&cursor=` → `Page[Asset]`
- `POST /assets` `{type, value, display_name?, owner_team?, criticality 1-5, environment, internet_facing, tags[], monitor_hibp?, monitor_asm?, monitor_brand?}` → 201 `Asset`
- `GET /assets/{id}`
- `PATCH /assets/{id}` (partial; `type` and `value` are immutable)
- `DELETE /assets/{id}`
- `POST /assets/{id}/verify` `{method: dns_txt|hibp_verified|ipam_import|registrar_record|manual_approval, evidence?}`
- `POST /assets/{id}/unverify` (also disables monitoring)
- `POST /assets/{id}/software` `{vendor, product, version?, cpe23?}` → 201
- `DELETE /assets/{id}/software/{software_id}`

`Asset` = `{id, type, value, display_name, owner_team, criticality, environment, internet_facing, tags, verified, verified_at, verification_method, monitor_hibp, monitor_asm, monitor_brand, software: [{id, vendor, product, version, cpe23}], created_at, updated_at}`

### Integrations (admin)
- `GET /integrations` → `[{id, kind, name, config, enabled, has_secret, secret_fingerprint, secret_updated_at, created_at, updated_at}]`
- `PUT /integrations/{name}` `{kind, config?, secret?, clear_secret?, enabled?}`
- `DELETE /integrations/{name}`

Kinds: `nvd`, `abusech`, `otx`, `misp`, `hibp`, `keycloak_admin`, `entra`, `okta`, `reset_webhook`, `twilio`, `shodan`, `censys`. Secrets are write-only.

### Governance (admin)
- `GET /audit?action=&actor_id=&target_type=&target_id=&outcome=&since=&until=` → `Page[{id, ts, actor_type, actor_id, actor_display, action, target_type, target_id, outcome, ip, user_agent, request_id, details, hash, prev_hash}]`
- `GET /audit/verify` → `{ok, checked, first_broken_id, head_id, head_hash, reason}`
- `GET /privacy/processing-records?check_type=&lawful_basis=&outcome=` → `Page[...]`
- `GET /privacy/retention`
- `PUT /privacy/retention/{data_class}` `{retention_days, legal_hold?, action?}`
- `GET /users` (`users:read`) → `[{id, display_name, email, roles, last_login_at}]`

## Module 1: threat intelligence

### IOCs
- `GET /iocs` (`iocs:read`) → `Page[IocSummary]`, sorted by `last_seen` desc. Filters: `q` (substring of value), `type`, `source` (feed key), `status`, `min_confidence`, `tag`, `technique`, `malware`, `seen_after`, `seen_before`.
  - `IocSummary` = `{id, type, value, status, confidence, tlp, first_seen, last_seen, expires_at, sources: [feed key], source_count, tags, threat_types, malware_families, attack_techniques}`
- `GET /iocs/stats` (`iocs:read`) → `{active, new_24h, by_type: {type: n}, by_source: {key: n}}`
- `GET /iocs/export?format=stix|csv&<filters>` (`iocs:export`) → file download.
  - `stix`: a STIX 2.1 bundle.
  - `csv`: formula-injection-safe; max 50 000 rows.
- `GET /iocs/{id}` → `IocDetail` = `IocSummary` + `{base_confidence, ttl_seconds, attributes, stix, sightings: [{source, source_name, source_ref, first_seen, last_seen, times_seen, source_confidence, context}]}`
- `POST /iocs/{id}/tags` `{add: [tag], remove: [tag]}` (`iocs:write`) → `IocDetail`
- `PATCH /iocs/{id}` `{status: "false_positive" | "active"}` (`iocs:write`) → `IocDetail`

### Allowlist
- `GET /allowlist` (`iocs:read`) → `[{id, type, value, reason, created_by, expires_at, created_at}]`
- `POST /allowlist` `{type, value, reason, expires_at?}` (`allowlist:write`) → 201. Matching IOCs become `allowlisted`.
- `DELETE /allowlist/{id}` (`allowlist:write`)

### Vulnerabilities
- `GET /vulnerabilities` (`vulns:read`) → `Page[VulnSummary]`. Filters: `q`, `kev`, `min_cvss`, `severity`, `matched`, `added_after`.
  - `VulnSummary` = `{cve_id, description (≤300 chars), cvss_score, cvss_severity, cvss_version, kev, kev_date_added, kev_due_date, kev_ransomware, published, last_modified, open_matches}`
- `GET /vulnerabilities/stats` → `{kev_total, kev_added_7d, open_matches, critical_open_matches}`
- `GET /vulnerabilities/{cve_id}` → `VulnSummary` + `{description, cvss_vector, cwe_ids, cpe_criteria, reference_urls, kev_required_action, kev_vendor, kev_product, kev_name, matches: [{id, asset_id, asset_value, asset_type, criticality, match_type, matched_on, status, first_matched_at}]}`
- `PATCH /vulnerabilities/{cve_id}/matches/{match_id}` `{status: open|mitigated|accepted_risk|false_positive}` (`vulns:write`)

### Feeds
- `GET /feeds?module=intel|regional` (`feeds:read`; no `module` = all sources) → `[{key, name, enabled, reliability, default_confidence, interval_seconds, requires_key, has_key, default_tlp, last_run_at, last_success_at, consecutive_failures, status: ok|failing|disabled|missing_key|never_run, last_run: FeedRun | null}]`
- `PATCH /feeds/{key}` `{enabled?, interval_seconds?, reliability?, default_confidence?, default_tlp?}` (`feeds:configure`). Enabling a regional source whose connector is not registered → 409 `connector_unavailable`.
- `POST /feeds/{key}/run` (`feeds:run`) → 202 `{queued: true}`
- `GET /feeds/{key}/runs?limit=` (`feeds:read`) → `[FeedRun]`
- `FeedRun` = `{id, trigger, status, started_at, finished_at, fetched, created, updated, rejected, allowlisted, error}`

### MITRE ATT&CK
- `GET /attack/techniques?q=&limit=` (`attack:read`) → `[{id, name, tactics, is_subtechnique, url}]`

## Module 2: breach & credential exposure

`Exposure` = `{id, email, email_masked, asset: {id, value}, breach: Breach, status, severity, risk_score, first_detected_at, assignee_id, reset_provider, reset_ref, reset_requested_at, reset_completed_at, accepted_until, closed_at}`
- `email` is the full address only with `exposures:read_pii`; otherwise it is the masked form.
- For sensitive breaches, callers without `exposures:read_sensitive` get `breach` = `{name: "restricted", title: "Sensitive breach (restricted)", data_classes: [], is_sensitive: true, ...}`.

`Breach` = `{name, title, domain, breach_date, added_date, pwn_count, data_classes, is_verified, is_sensitive, is_stealer_log, description}`. `description` is sanitized HTML.

| Endpoint | Permission | Notes |
|---|---|---|
| `GET /exposures?status=&asset_id=&breach=&severity=` | `exposures:read` | `Page[Exposure]`, sorted by `first_detected_at` desc |
| `GET /exposures/stats` | `exposures:read` | `{open, new_7d, by_status, by_severity, top_breaches: [{name, title, count}]}` (restricted names hidden) |
| `GET /exposures/domains` | `exposures:read` | `[{asset_id, domain, verified, monitor_hibp, last_checked_at, last_outcome, open_exposures}]` |
| `POST /exposures/check` | `exposures:check` | `{asset_id, lawful_basis, purpose, lia_ref?, consent_ref?}` → 202 `{queued: true, processing_record_id}`; verified + monitored domain only |
| `POST /exposures/bulk-reset` | `exposures:reset_bulk` | `{ids, provider, reason}` → `{requested, failed: [{id, error}]}` |
| `GET /exposures/{id}` | `exposures:read` | `Exposure` + `{score_breakdown, timeline: [{ts, action, actor_display, outcome, details}]}` |
| `POST /exposures/{id}/transition` | `exposures:workflow` | `{to, note?, accepted_until?}`; `accepted_risk` also needs `exposures:accept_risk` |
| `POST /exposures/{id}/reset` | `exposures:reset` | `{provider: keycloak|webhook|manual, note?}` → status `reset_requested` |
| `POST /exposures/{id}/reset/complete` | `exposures:workflow` | `{note?}` → `reset_completed` |
| `GET /breaches?q=&limit=` | `exposures:read` | `[Breach]` |

State machine:

| From | Allowed transitions |
|---|---|
| `new` | `triaged`, `false_positive` |
| `triaged` | `reset_requested`, `accepted_risk`, `false_positive` |
| `reset_requested` | `reset_completed`, `triaged` |
| `reset_completed` | `closed` |
| `accepted_risk` | `triaged`, `closed` |
| `false_positive` | `triaged` (admin) |

## Module 7: alerting & reporting

### Alerts
`AlertSummary` = `{id, title, severity, risk_score, status, event_type, rule: {id, name} | null, asset: {id, value, criticality} | null, attack_techniques, tags, occurrences, first_seen_at, last_seen_at, assignee: {id, display_name} | null, created_at}`

| Endpoint | Permission | Notes |
|---|---|---|
| `GET /alerts?status=&severity=&event_type=&technique=&asset_id=&q=&since=` | `alerts:read` | `status` and `severity` repeatable; sorted by `created_at` desc |
| `GET /alerts/stats` | `alerts:read` | `{open_by_severity, new_24h, by_status, top_techniques: [{id, name, count}]}` |
| `GET /alerts/{id}` | `alerts:read` | `AlertSummary` + `{summary, score_breakdown, cvss_score, entity_type, entity_id, evidence, notifications: [{channel_id, channel_name, channel_type, status, attempts, sent_at, last_error}], timeline}` |
| `POST /alerts/{id}/transition` | `alerts:write` | `{to: new|acknowledged|in_progress|resolved|false_positive|suppressed, note?}` |
| `POST /alerts/{id}/assign` | `alerts:write` | `{assignee_id: uuid | null}` |
| `PATCH /alerts/{id}` | `alerts:write` | `{tags?, attack_techniques?}`; technique ids validated |

### Rules
Condition JSON is one of:
- `{"all": [c...]}`
- `{"any": [c...]}`
- `{"not": c}`
- `{"field": "cve.cvss", "op": "gte", "value": 9}`

`RuleIn` = `{name, description?, enabled, event_type, conditions, severity_floor?, severity_override?, attack_techniques[], channel_ids[], dedup_window_seconds}`. `RuleOut` adds `{id, version, created_at, updated_at}`.

| Endpoint | Permission | Notes |
|---|---|---|
| `GET /rules` | `rules:read` | `[RuleOut]` |
| `POST /rules` | `rules:write` | 201 |
| `GET /rules/schema` | `rules:read` | `{event_types: [{id, label}], fields: {event_type: [{name, type: number|string|boolean|string_list|enum, label, enum?}]}, operators: {type: [op]}}` |
| `POST /rules/test` | `rules:write` | `{rule: RuleIn, event: {event_type, payload, asset_id?}}` → `{matched, risk_score, severity, reasons}` |
| `GET /rules/{id}` | `rules:read` | |
| `PUT /rules/{id}` | `rules:write` | `RuleIn` + `version`; 409 on a stale version |
| `DELETE /rules/{id}` | `rules:write` | |

### Channels
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /channels` | `channels:read` | `[{id, type, name, enabled, min_severity, config, has_secret, secret_fingerprint, created_at, updated_at}]` |
| `POST /channels` | `channels:write` | `{type, name, enabled?, min_severity?, config, secret?}` → 201 |
| `PUT /channels/{id}` | `channels:write` | |
| `DELETE /channels/{id}` | `channels:write` | |
| `POST /channels/{id}/test` | `channels:write` | `{ok, error?}` |

Configuration per channel type:

| Type | `config` | `secret` |
|---|---|---|
| slack | — | incoming webhook URL (`https://hooks.slack.com/...`) |
| email | `{recipients: [emails]}` | — |
| webhook | `{url}` | HMAC signing key; requests carry `X-Sentinel-Timestamp` and `X-Sentinel-Signature: sha256=hex(HMAC(key, ts + "." + body))` |
| syslog_cef | `{host, port, protocol: tcp|tls|udp}` | — |
| splunk_hec | `{url, index?, sourcetype?}` | HEC token |

### Reports
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /report-definitions` | `reports:read` | |
| `POST /report-definitions` | `reports:write` | `{name, report_type: executive_summary|alert_digest|ioc_digest|kev_exposure|breach_exposure, format: pdf|csv, schedule_cron?, timezone?, filters?, recipient_channel_ids?, enabled?}` |
| `PUT /report-definitions/{id}` | `reports:write` | |
| `DELETE /report-definitions/{id}` | `reports:write` | |
| `POST /reports/generate` | `reports:write` | `{report_type, format, period_start?, period_end?}` → 202 `{report_id}` |
| `GET /reports` | `reports:read` | `Page[{id, definition_id, report_type, format, status, size_bytes, sha256, period_start, period_end, created_at, expires_at, error}]` |
| `GET /reports/{id}/download` | `reports:read` | file with `Content-Disposition: attachment`; audited |

### Dashboard and realtime stream
- `GET /dashboard/summary` (`dashboard:read`) returns:
  ```
  {alerts:    {open_by_severity, new_24h},
   iocs:      {active, new_24h, by_type},
   vulns:     {kev_total, kev_added_7d, open_matches, critical_open_matches},
   exposures: {open, new_7d},
   feeds:     [{key, name, status, last_success_at}],
   generated_at}
  ```
- `GET /dashboard/timeseries?metric=alerts|iocs|exposures|kev&days=14` → `{metric, days, points: [{date, total, breakdown: {key: n}}]}`. Breakdown keys: alerts by severity, iocs by type, exposures by severity, kev → `{}`.
- `GET /stream` (`dashboard:read`) → `text/event-stream`.
  - Events: `alert.created`, `alert.updated` (data = `AlertSummary`), `feed.run_finished` (`{source_key, status, created, updated}`), `exposure.detected` (`{id, severity}`).
  - A `: keepalive` comment is sent every 15 s.

## Module 8: Central Asia threat feed (Stage 1)

Router `app/api/v1/regional.py`, prefix `/regional`. Published threat information only, from admin-approved sources.
No endpoint takes an e-mail, phone number or handle as a lookup key; items are masked before storage. Every change is
audited (`regional.source.*`, `regional.candidate.*`, `regional.dictionary.*`, `regional.settings.*`).

Shared validation: `key` `^[a-z0-9][a-z0-9_]{0,47}$`; `legal_ref` 2–64 chars `^[A-Za-z0-9][A-Za-z0-9 ._:/#()-]*$`;
`country` one of `UZ`, `KZ`, `KG`, `TJ`, `TM`; `interval_seconds` 900–604800. `config` is validated per connector
(see below) and must not hold secrets (422 `invalid_config`; the message never echoes the input).

### Sources and candidates
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/sources` | `regional:read` | `[RegionalSource]`, sorted by name |
| `POST /regional/sources` | `regional:configure` | `{key, name, connector, config?, reliability, source_type, legal_ref, country_focus, language?, publication_policy?, interval_seconds?, lia_ref?, source_family?, attribution?, notes?}` → 201, created **disabled**; 409 if the key exists |
| `PATCH /regional/sources/{key}` | `regional:configure` | any of the create fields except `key` and `connector`; a new `config` resets the cursor |
| `POST /regional/sources/{key}/enable` | `regional:configure` | 409 `connector_unavailable` while the connector is not registered (all of Stage 1) |
| `POST /regional/sources/{key}/disable` | `regional:configure` | |
| `GET /regional/candidates?status=proposed|approved|rejected` | `regional:read` | `[Candidate]` |
| `POST /regional/candidates/{id}/approve` | `regional:configure` | `{legal_ref, reliability?, publication_policy?, key?, name?, config?, interval_seconds?, lia_ref?}` → `Candidate` with `source_key`; creates a disabled source; 409 unless `proposed` |
| `POST /regional/candidates/{id}/reject` | `regional:configure` | `{note}` (1–500) → `Candidate`; 409 unless `proposed` |

- `RegionalSource` = `{key, name, connector, connector_available, enabled, status, reliability, interval_seconds, config, lawful_basis, purpose, lia_ref, last_run_at, last_success_at, consecutive_failures, last_run: FeedRun | null, profile}`
- `profile` = `{source_type, country_focus, language, publication_policy, legal_ref, approved_by, approved_at, source_family, attribution, notes}`; `publication_policy` defaults from the settings by reliability; `source_family` defaults to the web host without `www.` or `telegram:<channel>`.
- `Candidate` = `{id, key, name, url, connector, source_type, country_focus, language, suggested_reliability, evidence_url, rationale, status, decided_by, decided_at, decision_note, source_key}`
- `source_type`: `cert`, `regulator`, `vendor_research`, `news`, `regional_media`, `aggregator`, `telegram_channel`, `onion_site`. `publication_policy`: `auto`, `auto_labeled`, `review`, `never`.

`config` per connector:

| Connector | `config` |
|---|---|
| rss | `{url}` (https, public address: SSRF-checked) |
| html | `{url, list_selector?, item_selector?, title_selector?, link_selector?, date_selector?, max_items? (1–200)}` (selectors optional until the connector ships) |
| gdelt | `{query (≤ 200), countries: FIPS subset of UZ, KZ, KG, TI, TX}` |
| ransomwarelive | `{countries: subset of the five ISO codes}` |
| telegram_web | `{channel}` (public channel name, `^[A-Za-z][A-Za-z0-9_]{3,31}$`) |
| telegram_mtproto | `{channel, invite_approved_ref?}` |
| onion | `{base_url: http://<56 base32 chars>.onion/, list_paths: [1–10 paths]}`; never proposed as a candidate |

### Dictionary
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/dictionary?kind=&country=&q=&enabled=&limit=&cursor=` | `regional:read` | `Page[Term]`, ordered by kind and normalized value; `limit` default 100 |
| `POST /regional/dictionary` | `regional:dictionary` | `{kind, value, country?, lang?, script?, weight? (1–100, default 50), sector?, aliases?, enabled?, source_ref?}` → 201; `actor` and `campaign` need `source_ref`; 409 on a duplicate (kind, normalized, country); 422 `invalid_term` |
| `PATCH /regional/dictionary/{id}` | `regional:dictionary` | the create fields except `kind` |
| `DELETE /regional/dictionary/{id}` | `regional:dictionary` | 204; seeded terms → 409 `seeded_term` (disable them instead) |
| `POST /regional/dictionary/test` | `regional:read` | `{text}` (≤ 5000) → `{matches: [{kind, term_id, value, country, weight, span: [start, end], matched}], scores: {country or "*": 0–100}, threshold, relevant}`; nothing is stored, logged or audited |

- `Term` = `{id, kind, value, normalized, country, lang, script, weight, sector, aliases, enabled, source_ref, created_by, created_at, updated_at, seeded}`; `kind`: `country`, `city`, `tld`, `org`, `actor`, `campaign`, `keyword`.

### Items and settings
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/items?status=&source=&country=&since=&limit=&cursor=` | `regional:read` | `Page[Item]`, newest `fetched_at` first |
| `GET /regional/settings` | `regional:read` | `Settings` |
| `PUT /regional/settings` | `regional:configure` | `{publication_policy_by_reliability: {A..F}, thresholds: {immediate_min_severity, region_min_score 1–100}, digest: {time HH:MM, timezone (IANA), enabled}, global_critical_enabled, llm: {enabled, telegram_content_allowed, daily_budget_usd}, legal_ref?}`; switching `telegram_content_allowed` on needs `legal_ref` (422 `legal_ref_required`) |

- `Item` = `{id, source_key, title, snippet, canonical_url, language, published_at, fetched_at, last_seen_at, status, countries, category, severity, contains_personal_data, redaction_counts}`. Text fields are masked; `redaction_counts` holds counts per category (`email`, `phone`, `card`, `national_id`, `passport`, `secret`, `address`), never values.
- `Settings` = the `PUT` body without `legal_ref`, plus `llm.telegram_legal_ref`, `updated_by`, `updated_at`.

## Domain events (transactional outbox → `app.core.events`)
| Event | Emitted by | Payload |
|---|---|---|
| `ioc.created` | intel (indicator sink) | `{ioc_id, type, value, confidence, sources, tags, threat_types, malware_families, tlp, attack_techniques}` |
| `ioc.updated` | intel (internal, re-index) | `{ioc_id}` |
| `ioc.asset_match` | intel | `ioc.created` fields + `{asset_id}` |
| `vuln.created` | vulns (vulnerability sink) | `{cve_id, cvss_score, cvss_severity, kev, kev_ransomware, cwe_ids, vendors, products}` |
| `vuln.kev_added` | vulns | `vuln.created` fields + `{kev_date_added, kev_due_date, kev_name}`. Only for CVEs that CISA listed in the last 14 days, so the first catalogue sync does not flood alerting. |
| `vuln.asset_match` | vulns | `vuln.created` fields + `{asset_id, match_type}` |
| `exposure.detected` | exposure | `{exposure_id, asset_id, breach_name, data_classes, is_sensitive, is_verified, is_stealer_log, breach_added_days_ago, email_masked, risk_score, severity}` |
| `feed.failed` | feeds runner (`app.feeds`) | `{source_key, run_id, consecutive_failures, error}` |
| `regional.item_created` | regional (`app.regional.sink`, report sink) | `{item_id, source_key, status}`; ids only, no text. No consumer in Stage 1 |

Realtime-only messages (Redis pub/sub `sentinel:events`, via `publish_realtime`): `alert.created`, `alert.updated`, `feed.run_finished`, `exposure.detected`.
