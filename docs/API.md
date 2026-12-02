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
- `PATCH /feeds/{key}` `{enabled?, interval_seconds?, reliability?, default_confidence?, default_tlp?}` (`feeds:configure`). Enabling a regional source whose connector is not registered → 409 `connector_unavailable`. Enabling an `onion` source here → 409 `regional_configure_required` (Stage 6: only `POST /regional/sources/{key}/enable` enables it, with `regional:configure`).
- `POST /feeds/{key}/run` (`feeds:run`) → 202 `{queued: true}`. An `onion` source is queued for the darkweb worker (`sentinel.darkweb.pull`), at most once until that pull starts: a second request while one waits still answers 202 and queues nothing.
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
| telegram | `{chat_id, regional_feed?}`: `chat_id` is a channel `@username` or its `-100…` id; `regional_feed: true` makes it receive Module 8 posts and digests (default false: alerts only) | bot token from @BotFather (`<bot id>:<key>`). Saving, and `POST /channels/{id}/test` before its test message, check it with the Bot API: `getMe`, `getChat` (must be a channel) and `getChatMember` (the bot must be an administrator with `can_post_messages`, or the creator); 422 with the reason (`Telegram rejected the bot token (401 Unauthorized)`, `chat not found: …`, `the bot is not an administrator of the channel…`, `…cannot post: enable its 'Post messages' right`). The token is never returned, logged or audited |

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

## Module 8: Central Asia threat feed (Stages 1-5)

Router `app/api/v1/regional.py`, prefix `/regional`. Published threat information only, from admin-approved sources.
No endpoint takes an e-mail, phone number or handle as a lookup key; items are masked before storage. Every change is
audited (`regional.source.*`, `regional.candidate.*`, `regional.dictionary.*`, `regional.settings.*`,
`regional.incident.*`).

Shared validation: `key` `^[a-z0-9][a-z0-9_]{0,47}$`; `legal_ref` 2–64 chars `^[A-Za-z0-9][A-Za-z0-9 ._:/#()-]*$`;
`country` one of `UZ`, `KZ`, `KG`, `TJ`, `TM`; `interval_seconds` 900–604800. `config` is validated per connector
(see below) and must not hold secrets (422 `invalid_config`; the message never echoes the input).

### Sources and candidates
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/sources` | `regional:read` | `[RegionalSource]`, sorted by name |
| `POST /regional/sources` | `regional:configure` | `{key, name, connector, config?, reliability, source_type, legal_ref, country_focus, language?, publication_policy?, interval_seconds?, lia_ref?, source_family?, attribution?, notes?}` → 201, created **disabled**; 409 if the key exists. `onion` (Stage 6): `source_type` must be `onion_site` (422) and `publication_policy` `never` or omitted (409 `publication_policy_locked`); the processing purpose is `darkweb_watch` |
| `PATCH /regional/sources/{key}` | `regional:configure` | any of the create fields except `key` and `connector`; a new `config` resets the cursor |
| `POST /regional/sources/{key}/enable` | `regional:configure` | 409 `connector_unavailable` while the connector is not registered (Stage 2 registers `rss`, `html`, `gdelt`, `ransomwarelive`); 409 `config_incomplete` for an `html` or `onion` source without its selector profile; an `onion` source is enabled even when it overlaps an enabled `ransomwarelive` source, but the response carries `warnings` (also stored in the audit row); a `ransomwarelive` source is keyed (`requires_key`): the scheduler skips it, and a manual run answers like other keyed feeds, until `PUT /integrations/ransomwarelive` holds the key |
| `POST /regional/sources/{key}/disable` | `regional:configure` | |
| `GET /regional/candidates?status=proposed|approved|rejected` | `regional:read` | `[Candidate]` |
| `POST /regional/candidates/{id}/approve` | `regional:configure` | `{legal_ref, reliability?, publication_policy?, key?, name?, config?, interval_seconds?, lia_ref?}` → `Candidate` with `source_key`; creates a disabled source; 409 unless `proposed` |
| `POST /regional/candidates/{id}/reject` | `regional:configure` | `{note}` (1–500) → `Candidate`; 409 unless `proposed` |

- `RegionalSource` = `{key, name, connector, connector_available, enabled, status, reliability, interval_seconds, config, lawful_basis, purpose, lia_ref, last_run_at, last_success_at, consecutive_failures, last_run: FeedRun | null, profile, warnings}`; `warnings` (Stage 6) is filled only in the response to an enable request: soft warnings such as an onion source whose group an enabled ransomware.live source already reports
- `profile` = `{source_type, country_focus, language, publication_policy, legal_ref, approved_by, approved_at, source_family, attribution, notes}`; `publication_policy` defaults from the settings by reliability; `source_family` defaults to the web host without `www.` or `telegram:<username>`.
- `Candidate` = `{id, key, name, url, connector, source_type, country_focus, language, suggested_reliability, evidence_url, rationale, status, decided_by, decided_at, decision_note, source_key}`
- `source_type`: `cert`, `regulator`, `vendor_research`, `news`, `regional_media`, `aggregator`, `telegram_channel`, `onion_site`. `publication_policy`: `auto`, `auto_labeled`, `review`, `never`.

`config` per connector:

| Connector | `config` |
|---|---|
| rss | `{url}` (https, public address: SSRF-checked) |
| html | `{url, item_selector, title_selector, link_selector?, date_selector?, summary_selector?, list_selector?, date_formats? (≤ 5), fetch_article? (default false), article_selector?, max_articles_per_run? (1–30, default 10), max_items? (1–200)}`; the selectors are needed before enabling |
| gdelt | `{query (≤ 200), countries: FIPS subset of UZ, KZ, KG, TI, TX}` |
| ransomwarelive | `{countries: subset of the five ISO codes}`; the API key lives only in integration `ransomwarelive` (Vault Transit); `publication_policy` is locked to `never` (409 `publication_policy_locked`) |
| telegram_web | `{username}`: a public channel username, `^[A-Za-z0-9_]{5,32}$` (a leading `@` or a `https://t.me/<username>` link is accepted and reduced to the username). `source_type` must be `telegram_channel`; `publication_policy` defaults to `review` |
| telegram_mtproto | exactly one of `{username}` or `{invite_link: https://t.me/+<hash>, invite_approval_ref}` (an invite link needs the owner's approval reference). Invite links are stored but runs fail with `invite_join_not_implemented` (no joins in this release). Enabling needs the API credentials and a stored login session: otherwise 409 `telegram_not_logged_in` (also on `PATCH /feeds/{key}` with `enabled: true`) |
| onion | `{base_url: http://<56 base32 chars>.onion (v3 only), list_paths: [1–10 distinct paths, each starting with one /, ≤ 200 chars], group? (the actor, 2–64), list_selector?, item_selector, victim_selector and/or title_selector, date_selector?, summary_selector?, date_formats? (≤ 5), max_bytes? (1024 to 2 MB), max_items? (1–200), min_interval_seconds? (5–3600, default 10)}`. Stage 6: the owner types the address in; it is never proposed as a candidate (DB CHECK). The selectors are needed before enabling. Runs only on the darkweb worker, through Tor; `source_type` `onion_site`, `publication_policy` locked to `never` |

### Dictionary
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/dictionary?kind=&country=&q=&enabled=&limit=&cursor=` | `regional:read` | `Page[Term]`, ordered by kind and normalized value; `limit` default 100 |
| `POST /regional/dictionary` | `regional:dictionary` | `{kind, value, country?, lang?, script?, weight? (1–100, default 50), sector?, aliases?, enabled?, source_ref?}` → 201; `actor` and `campaign` need `source_ref`; 409 on a duplicate (kind, normalized, country); 422 `invalid_term` |
| `PATCH /regional/dictionary/{id}` | `regional:dictionary` | the create fields except `kind` |
| `DELETE /regional/dictionary/{id}` | `regional:dictionary` | 204; seeded terms → 409 `seeded_term` (disable them instead) |
| `POST /regional/dictionary/test` | `regional:read` | `{text}` (≤ 5000) → `{matches: [{kind, term_id, value, country, weight, span: [start, end], matched}], scores: {country or "*": 0–100}, threshold, relevant}`; nothing is stored, logged or audited |

- `Term` = `{id, kind, value, normalized, country, lang, script, weight, sector, aliases, enabled, source_ref, created_by, created_at, updated_at, seeded}`; `kind`: `country`, `city`, `tld`, `org`, `actor`, `campaign`, `keyword`.

### Incidents (Stage 2)
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/incidents?country=&category=&severity=&source=&review_status=&global_critical=&since=&until=&q=&limit=&cursor=` | `regional:read` | `Page[Incident]`, newest `last_seen_at` first; without `review_status` incidents reviewed `irrelevant` are hidden; `source` = a source key with at least one item in the incident; `since`/`until` on `last_seen_at`; `q` (1–200) matches the masked title |
| `GET /regional/incidents/{id}` | `regional:read` | `IncidentDetail`; 404 `not_found` |
| `POST /regional/incidents/{id}/review` | `regional:review` | `{action: "relevant" or "irrelevant", note? (1–500)}` → `IncidentDetail`; audited `regional.incident.review` (`from`, `to`, `note`, `items_updated`). Nothing is deleted: `irrelevant` hides the incident from the default feed and marks its `relevant`/`needs_review` items `rejected`; `relevant` moves its `needs_review` items to `relevant` |

- `Incident` = `{id, title, category, severity, countries, sectors, actors, cves, is_claim, global_critical, confidence (0–1), source_count, independent_source_count, review_status, victim_disclosure, summary_uz, summary_source, first_seen_at, last_seen_at, telegram, onion}`; `telegram` is true when at least one report comes from a Telegram connector; `onion` (Stage 6) when at least one comes from an onion listing (such incidents are never published and never reach an LLM)
- `IncidentDetail` = `Incident` + `{iocs: [{type, value}], mentions, confidence_breakdown: [{family, source_key, reliability, p}], cve_links: [{cve_id, known, kev}], claimed_victim, review_note, reviewed_by, reviewed_at, items: [{id, source_key, title, snippet, canonical_url, language, published_at, fetched_at, status, countries, category, severity, is_claim, classifier, contains_personal_data, connector, has_media, media: [Media]}], sources: [{key, name, connector, reliability, source_type, source_family, publication_policy}]}`. `claimed_victim` (masked, an organisation) is `null` unless the caller has `regional:review` or `victim_disclosure` is `named`. `mentions` are hosts named in the text (e.g. the victim's site), never indicators.

### Overview (Stage 7)
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/overview` | `regional:read` | `{generated_at, windows: [OverviewWindow (7 days), OverviewWindow (30 days)], pipeline: Pipeline}`. Read-only aggregate for the `/regional/overview` page; no text, no source names (source health comes from `GET /regional/sources`) |

- `OverviewWindow` = `{days, since, total, without_country, by_country: {UZ, KZ, KG, TJ, TM}, by_category: {<every category>}, by_severity: {info, low, medium, high, critical}}`: incidents with `last_seen_at >= since`, without those reviewed `irrelevant` (the feed's default). An incident counts once per country it names; `without_country` counts those that name none (for example global-critical KEV entries). Every known key is present, with 0 when empty.
- `Pipeline` = `{llm_enabled, media_enabled, vision_enabled, publishing_enabled, telegram_sources_enabled, onion_sources_enabled}`: the stored switches (`GET /regional/settings`) and the number of enabled Telegram (`telegram_web`, `telegram_mtproto`) and onion sources. All off and 0 on a fresh install. Whether a worker or a compose profile runs is not visible here.

### Local LLM (Stage 2)
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/llm/status` | `regional:configure` | `{enabled, provider, model, configured, reachable, model_present, version, error, today: {calls, prompt_tokens, output_tokens, errors, cache_hits}, max_daily_calls, cap_reached, telegram_content_allowed}`. `configured` = `SENTINEL_REGIONAL_LLM_URL` is set; reachability comes from `GET /api/tags` and `/api/version` through the proxy; `error` is a code (`not_configured`, `unreachable`, `model_missing`, `http_<status>`), never upstream text |

### Telegram (Stage 4)
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/telegram/status` | `regional:configure` | `{api_credentials_present, session_present, account_first_name, logged_in_at, last_flood_wait: {seconds, at, source_key} or null, web_sources_enabled, mtproto_sources_enabled, login_command}`. Never returns the api_id, api_hash, session, phone number or code. Login and logout are not API operations: the owner runs `make telegram-login` / `make telegram-logout` on the host |

Run failure codes of the Telegram connectors: `telegram_not_logged_in`, `telegram_flood_wait` (the source is paused until `next_run_at`), `telegram_channel_unavailable` (unknown, private, or a group instead of a broadcast channel), `invite_join_not_implemented`, `telegram_busy` (another process holds the MTProto client), `forbidden_telegram_method`.

Run errors of the onion connector (Stage 6; `FeedRun.error` is `<Type>: <message>` and never names the onion host or a path, only the path's position): `TorUnavailable` (no Tor proxy configured, malformed, or not reachable: there is no fallback), `OnionUnreachable` (Tor could not reach the service, or a timeout), `OnionPolicyError` (an address or path the policy refuses; nothing was contacted), `ContentRefused` (not `text/html`; not downloaded), `ResponseTooLarge` (over the size cap, also after decompression), `AccessBlocked` (401/403/407/429/451, or a login/CAPTCHA page: nothing is submitted), `RedirectRefused` (3xx: never followed; list the target path instead), `UpstreamError` (another HTTP status), `FetchPolicyError` (an incomplete selector profile), `OnionConnectorError` (an unexpected parser failure, without detail).

### Items and settings
| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/items?status=&source=&country=&since=&limit=&cursor=` | `regional:read` | `Page[Item]`, newest `fetched_at` first |
| `GET /regional/items/{id}` | `regional:read` | `Item` + `{media: [Media]}` (Stage 5); 404 `not_found` |
| `GET /regional/settings` | `regional:read` | `Settings` |
| `PUT /regional/settings` | `regional:configure` | `{publication_policy_by_reliability: {A..F}, thresholds: {immediate_min_severity, region_min_score 1–100, region_borderline_score? 1–100 ≤ region_min_score (default half the minimum)}, digest: {time HH:MM, timezone (IANA), enabled}, global_critical_enabled, llm: {enabled, telegram_content_allowed, daily_budget_usd, provider? ("ollama"), model? (null = server default), max_daily_calls? (1–20000, default 500)}, legal_ref?}`; switching `telegram_content_allowed` on needs `legal_ref` (422 `legal_ref_required`) |

- `Item` = `{id, source_key, title, snippet, canonical_url, language, published_at, fetched_at, last_seen_at, status, countries, category, severity, contains_personal_data, redaction_counts, incident_id, is_claim, classifier, classify_note, connector, has_media, media_count}`; `connector` is the source's connector (`telegram_web`/`telegram_mtproto` mark Telegram posts, whose `canonical_url` is `https://t.me/<username>/<id>`); `has_media` says the post had attachments (files are never downloaded; Stage 5 analyses `telegram_web` photos while image analysis is on); `media_count` is the number of analysed images (`GET /regional/items/{id}` lists them); `status` is `new`, `relevant`, `needs_review`, `published` or `rejected`; `classifier` is `rules` or `llm:<model>`; `classify_note` a reason code (`telegram_gate`: a Telegram item the LLM was not allowed to see; `onion_gate`: an onion item, which no LLM ever sees). Items of `onion` sources (Stage 6) have `canonical_url` null and `is_claim` true. Text fields are masked; `redaction_counts` holds counts per category (`email`, `phone`, `card`, `national_id`, `passport`, `secret`, `address`), never values.
- `Settings` = the `PUT` body without `legal_ref`, plus `llm.telegram_legal_ref`, `publishing: {enabled, enabled_at, auto_llm_summary}` (Stage 3), `media: {enabled, vision_enabled}` (Stage 5), `updated_by`, `updated_at`. The `PUT` body refuses `publishing` and `media` (422): they have their own endpoints.

### Publishing (Stage 3)
Posts go to enabled `telegram` channels with `config.regional_feed = true` (see Channels), only while publishing is
switched on. The flow and the policy matrix are in ARCHITECTURE §3.1c.

| Endpoint | Permission | Notes |
|---|---|---|
| `GET /regional/review?limit=&cursor=` | `regional:review` | `Page[ReviewItem]`: incidents with `publish_decision = review` and no publication decision yet, not `irrelevant`, seen in the last 72 h; newest `last_seen_at` first |
| `POST /regional/incidents/{id}/publish` | `regional:review` | `{note? (1–500), victim_disclosure? ("named" or "sector_only")}` → `PublishDecision`; audited `regional.incident.publish_approve` (`decision`, `from`, `victim_disclosure`, `note`). 409 `publication_never` for incidents with a `never` source (ransomware.live, onion). `named` shows the organisation only when the incident has a reliability A–B source or ≥ 2 independent source families; otherwise the post still says sector + country |
| `POST /regional/incidents/{id}/reject` | `regional:review` | `{note? (1–500)}` → `PublishDecision`; audited `regional.incident.publish_reject`. The incident stays in the feed; only its publication is refused |
| `POST /regional/incidents/{id}/edit-summary` | `regional:review` | `{summary_uz}` (10–1200 characters, no control characters except newline) → `PublishDecision`; the text is masked like collected text and kept as `summary_source = analyst` (the pipeline never overwrites it); audited `regional.incident.edit_summary` with the previous `summary_source` and the length, never the text |
| `GET /regional/publications?status=&kind=&incident_id=&limit=&cursor=` | `regional:read` | `Page[Publication]`, newest first |
| `PUT /regional/settings/publishing` | `regional:configure` | `{enabled, auto_llm_summary?}` → `Settings`. Off by default. Switching on records `enabled_at`: only incidents seen afterwards (or approved by an analyst) are posted. `auto_llm_summary` (default false; omitted or `null` keeps the current value) lets posts no analyst approved carry the LLM summary instead of the template summary; it never moves `enabled_at`. Audited `regional.settings.publishing` (`enabled`, `auto_llm_summary`, `changed`, `feed_channels`) only when a value changes |

- `ReviewItem` = `Incident` + `{publish_decision, publish_review, pending_kind ("post" or "update": a post was sent and approving sends a reply), claimed_victim (masked), victim_may_be_named, preview}`; `preview` is the post as plain text, as an approval would publish it (with the LLM summary, which approval allows).
- Summaries in posts and digest lines: an analyst's summary always; an LLM summary only for incidents an analyst approved, or with `publishing.auto_llm_summary`; otherwise the template summary built from the structured fields (it names no one).
- `PublishDecision` = `{incident_id, publish_decision (auto, auto_labeled, review, never), publish_review (approved, rejected or null), victim_disclosure, summary_uz, summary_source, publishing_enabled, scheduled}`. `scheduled`: `post` (within a minute), `digest` (the next daily digest), `held` (publishing is off or no feed channel is enabled; it goes out once both are on, within 72 h of the incident's last report) or `none` (not approved, older than 72 h, or below `immediate_min_severity` with the digest off).
- `Publication` = `{id, incident_id, channel_id, channel_name, kind (post, update, digest), status (pending, sent, retrying, failed, dead), decision, attempts, next_attempt_at, sent_at, telegram_message_id, reply_to_message_id, last_error (sanitized, never the token), digest_date, incident_count, created_at}`.
- Tasks: `sentinel.regional.publish_due` (every minute: decide, plan, send) and `sentinel.regional.digest` (every minute; sends once per local date after `digest.time`).

### Image analysis (Stage 5)
Images attached to kept reports are sanitized and read with OCR by the opt-in media worker (compose profile
`media`); the flow and its limits are in ARCHITECTURE §3.1d. **No endpoint serves an image**: responses carry only
what was derived from it, never bytes, a URL or a quarantine path.

| Endpoint | Permission | Notes |
|---|---|---|
| `PUT /regional/settings/media` | `regional:configure` | `{enabled, vision_enabled}` (both required, booleans; extra keys 422) → `Settings`. Both off by default. `enabled` starts image analysis for reports kept from then on (it needs the media worker); `vision_enabled` adds the local vision model, which runs only while `enabled` and `llm.enabled` are on, never for an image with personal data, and for Telegram images only while `llm.telegram_content_allowed` is on. Audited `regional.settings.media` (`enabled`, `vision_enabled`, `changed`) only when a value changes |

- `Media` = `{sha256, mime, width, height, status (queued, processing, done, rejected, failed), note, image_kind, ocr_text, ocr_langs, contains_personal_data, description_uz, visible_domains, visible_orgs, visible_actors, vision_model, quarantined, stored_until, created_at}`. `note` is a reason code (`decode_decompression_bomb`, `decode_too_many_pixels`, `ocr_timeout`, `mrz`, `id_document`, `people_list`, `telegram_gate`, `llm_disabled`, `llm_cap_reached`, …). `ocr_text` is masked like collected text; for an image with `contains_personal_data` it is `null` unless the caller has `regional:review`. `image_kind`: `screenshot_leak_claim`, `defacement`, `phishing_page`, `document`, `chart`, `other` (from the vision model). `quarantined` says a metadata-free copy is still on the media worker's volume, deleted by `stored_until` (7 days at most).
- An incident with a personal-data image is published only after an analyst's approval (`publish_decision` capped at `review`).
- Tasks: `sentinel.media.intake`, `sentinel.media.process`, `sentinel.media.purge` (queue `media`, media worker only) and `sentinel.regional.media_tick` (every 15 minutes, queue `regional`).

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
| `feed.failed` | feeds runner (`app.feeds`) | `{source_key, run_id, consecutive_failures, error}`; for every feed source, the built-in intel feeds and the Module 8 regional sources alike. The rule field `feed.source_key` is free text (`string`: eq, in, starts_with, contains; case-insensitive), so a rule can name a regional source key (RG-02e) |
| `regional.item_created` | regional (`app.regional.sink`, report sink) | `{item_id, source_key, status}`; ids only, no text. No consumer (processing is driven by `sentinel.regional.pull`) |
| `regional.item_published` | regional publishing (`app.regional.publish.sender`) | `{item_id, incident_id, publication_id}`; ids only, no text. One per item that a sent post or update published (the item moves `relevant` → `published`; items waiting for review keep their status; a digest marks nothing). No consumer yet (RG-03c) |
| `regional.asset_match` | regional pipeline | `{incident_id, item_id, asset_id, matched, category, severity, countries, is_claim, confidence (0–100), source_key}`; a verified domain/hostname asset or a `monitor_brand` brand asset is named in a regional report. Alert event type with fields `regional.*`, scored by `score_regional_match` (severity, claim penalty, asset criticality); entity `regional_incident` |

Realtime-only messages (Redis pub/sub `sentinel:events`, via `publish_realtime`): `alert.created`, `alert.updated`, `feed.run_finished`, `exposure.detected`.
