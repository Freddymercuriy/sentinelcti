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
- `GET /feeds` (`feeds:read`) → `[{key, name, enabled, reliability, default_confidence, interval_seconds, requires_key, has_key, default_tlp, last_run_at, last_success_at, consecutive_failures, status: ok|failing|disabled|missing_key|never_run, last_run: FeedRun | null}]`
- `PATCH /feeds/{key}` `{enabled?, interval_seconds?, reliability?, default_confidence?, default_tlp?}` (`feeds:configure`)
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

Realtime-only messages (Redis pub/sub `sentinel:events`, via `publish_realtime`): `alert.created`, `alert.updated`, `feed.run_finished`, `exposure.detected`.
