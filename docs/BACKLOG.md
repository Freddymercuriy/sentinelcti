# SentinelCTI — MVP Backlog

Sizing (one engineer): **S** ≤ 1 day · **M** 2–3 days · **L** 4–5 days.
MVP = Phases 0–2: feeds, then alerts and breach exposure. ASM, identity risk and leak monitoring follow.
Every backend item is done test-first. "Done" means merged, CI green, documented, and audited actions covered by tests.

## Phase 0 — Foundation (~2 weeks)

| ID | Item | Acceptance criteria | Size |
|---|---|---|---|
| F-01 | Repo, tooling, CI skeleton | ruff, mypy, pytest, eslint, tsc, Docker builds; CI green on `main`; pre-commit hooks | M |
| F-02 | Config, secrets, crypto | pydantic-settings; `SecretsProvider` (Vault KV, env); `CryptoProvider` (Vault Transit, local AES-GCM); app refuses to boot in prod with dev crypto or default secrets | M |
| F-03 | DB baseline | Alembic migration for all Phase 0–2 tables with CHECK constraints; seeds for feed sources and retention policies | M |
| F-04 | Immutable audit log | Insert-only grants; UPDATE/DELETE/TRUNCATE triggers; hash-chain trigger; `/audit/verify`. Tests prove UPDATE/DELETE fail and tampering is detected | M |
| F-05 | OIDC BFF + sessions | Code + PKCE login, callback, logout; Redis sessions (idle 30 min, absolute 8 h, rotation at login); MFA check via amr/acr; bearer JWT for service clients (iss/aud/exp, alg allowlist, JWKS cache + rotation) | L |
| F-06 | RBAC | Permission matrix per ARCHITECTURE §4.1; `require(perm)` dependency; a test enumerates every route and fails on any route without a permission | S |
| F-07 | HTTP hardening | CSP and security headers, CORS allowlist, CSRF (double-submit + Origin), body-size limit, Redis rate limiter (429 + Retry-After), error handler with correlation id, log scrubbing | M |
| F-08 | Privacy core | `processing_records` with DB-enforced basis; retention table + purge task; masking helpers | M |
| F-09 | Assets | CRUD (Admin); verification status; criticality; software inventory; verified-only guard used by every monitor | M |
| F-10 | Dev stack | docker compose with all services; Keycloak realm (roles, OTP required, demo users); Vault dev init (Transit key); Mailpit; `make up` healthy in < 3 min | M |
| F-11 | Web shell | Next.js shell; dark SOC theme; navigation; `/me`; role-aware UI; error and empty states | M |

## Phase 1 — Threat feeds, module 1 (~3 weeks)

| ID | Item | Acceptance criteria | Size |
|---|---|---|---|
| TF-01 | Connector framework | `Connector.fetch() → Iterable[Observation]`. Per source: rate limit, timeout, max body size, retries with jitter. Each run writes `feed_runs` + a processing record and persists the cursor | M |
| TF-02 | Canonicalization | Refang; IPv4/IPv6 normalization with bogon drop; domain lowercase + IDNA + trailing dot; URL scheme/host case, default port, fragment; hash type by length. Property-based tests | M |
| TF-03 | STIX 2.1 mapping | Indicator + SCO (deterministic ids) + `based-on`; Malware and Vulnerability SDOs; TLP markings; output validates with the `stix2` library | M |
| TF-04 | Dedupe + scoring | Upsert by uuid5; sightings per source; noisy-OR confidence; TTL and decay; nightly expiry job | M |
| TF-05 | CISA KEV | Full pull; diff → `vuln.kev_added`; KEV fields on vulnerabilities | S |
| TF-06 | NVD CVE API 2.0 | Incremental lastMod window (≤ 120 d); pagination; 6 s / 0.6 s pacing without / with key; CVSS 4.0/3.1/3.0 extraction; CPE criteria; KEV CVE backfill | M |
| TF-07 | abuse.ch: URLhaus, MalwareBazaar, ThreatFox | Auth-Key header; recent windows; field mapping; reporter fields dropped | M |
| TF-08 | AlienVault OTX | Subscribed pulses since cursor; indicator type mapping; email indicators dropped; `attack_ids` → ATT&CK tags | S |
| TF-09 | MISP (optional) | restSearch, `to_ids` only, TLP from tags, disabled by default | S |
| TF-10 | Allowlist | CRUD; applied at ingest and retroactively | S |
| TF-11 | Search, filter, tag, export | Filters: type, source, status, min confidence, tag, technique, seen range. Keyset pagination. OpenSearch with PG fallback. Audited tag add/remove. STIX bundle export | M |
| TF-12 | CVE ↔ asset matching | vendor/product (+CPE) against `asset_software`; emits `vuln.asset_match` | S |
| TF-13 | UI: IOC explorer, CVE/KEV view, feed health | Filters; detail drawer with sightings and STIX JSON; feed run history | M |

## Phase 2 — Alerting (module 7) + breach exposure (module 2) → MVP (~3 weeks)

| ID | Item | Acceptance criteria | Size |
|---|---|---|---|
| AL-01 | Outbox dispatcher | At-least-once delivery; idempotent consumers; poison events parked after N attempts | S |
| AL-02 | Risk scoring | Formula per ARCHITECTURE §5.3; breakdown stored; table-driven tests | S |
| AL-03 | Rule engine | JSON conditions; field registry per event type; operators per DATA_MODEL; validation on save; no eval or regex in MVP | M |
| AL-04 | Alert lifecycle | Fingerprint dedup and occurrences; ack, assign, resolve, false-positive, suppress; all audited | M |
| AL-05 | ATT&CK | Technique catalog sync; validation; heuristic defaults; rule-added tags | S |
| AL-06 | Channels | Slack; SMTP; webhook (HMAC-SHA256 signature + timestamp headers); syslog CEF over TCP/TLS; Splunk HEC. SSRF guard; retries with backoff; delivery log | L |
| AL-07 | Reports | CSV (injection-safe); PDF (ReportLab); cron schedules; storage; authenticated download; retention | M |
| AL-08 | Real-time | Redis pub/sub → SSE `/api/v1/stream`; live dashboard counters and charts | S |
| EX-01 | HIBP client | breacheddomain, subscribeddomains, breaches; UA + key headers; 429 `Retry-After` handling | S |
| EX-02 | Exposure ingest | Verified-domain guard; processing record; diff; encrypt + HMAC + mask; emits `exposure.detected` | M |
| EX-03 | Reset workflow | State machine; providers: Keycloak admin, generic webhook/ITSM, manual. Bulk reset Admin-only | M |
| EX-04 | UI: dashboard, alerts, rules, exposures, reports | Rule builder; exposure workflow actions; report schedules and downloads | L |
| MVP-01 | Hardening pass | ASVS L2 checklist walk-through; threat model review; DPIA sign-off; dependency audit | M |

### MVP exit criteria
1. `make up` brings the stack up healthy. An analyst logs in through the IdP with MFA.
2. KEV and NVD ingest live. abuse.ch, OTX and HIBP connectors run live when keys are configured and pass fixture-based tests otherwise.
3. A KEV CVE matching a criticality-5 asset raises a critical alert in Slack within 60 s of ingest.
4. A new HIBP exposure produces an alert and can be driven to `closed` through the reset workflow, with every step in the audit log.
5. `/audit/verify` passes; a tampering test makes it fail.
6. CI is green: unit + integration tests, SAST, dependency audit, image scan, manifest validation.

## Phase 3 — Attack surface (module 4) + brand protection (module 3)
- ASM-01: Shodan and Censys connectors. The query builder accepts only verified CIDRs and domains.
- ASM-02: Service snapshots and diffs, alerting on new port, closed port, new service, certificate expiring (≤ 30 d) and expired certificate.
- ASM-03: TLS certificate inventory.
- BR-01: Typosquat generator covering omission, insertion, replacement, transposition, homoglyph, bitsquat, hyphenation, TLD swap and subdomain, with a DNS registration check.
- BR-02: Certificate-transparency monitoring (CertStream live + crt.sh backfill) for brand terms and look-alikes.
- BR-03: Takedown tickets with a state machine, evidence pack and registrar/host abuse contacts.

## Phase 4 — Customer identity risk (module 6)
- ID-01: `POST /api/v1/identity-risk/score`, callable only by the org's own services (OIDC client credentials). Requires `consent_ref` or a contract basis and records a processing record.
- ID-02: Signals:
  - phone validity and line type (Twilio Lookup v2)
  - disposable-email domain list
  - MX check
  - email/IP reputation provider
  - velocity counters in Redis keyed by HMAC, with TTL
- ID-03: Output is a score 0–100, reason codes and a decision. No raw identifiers are stored; retention is 30 d. A contract test asserts that no search-by-identifier endpoint exists.
- ID-04: Governance: explainability, bias review and an appeal path, documented in the DPIA.

## Phase 5 — Leak and dark-surface monitoring (module 5)
- LK-01: Approved-source registry. A legal sign-off reference is required per source.
- LK-02: Collectors for public paste sites and approved public channels; keyword/domain watch.
- LK-03: Redaction at capture (secrets and PII masked), a human review queue, and escalation to an alert only by a reviewer.

## Phase 6 — Scale and assurance
TAXII 2.1 server, SCIM provisioning, HA/DR drills, external penetration test, ASVS L2 verification.
