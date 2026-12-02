# SentinelCTI — Threat Model

| Field | Value |
|---|---|
| Document | TM-SENTINEL-001, version 0.1 (draft for review) |
| Date | 2026-12-02; Module 8 abuse cases 2026-12-03 |
| Scope baseline | `main` at f801c5f: foundation, Module 1 (feeds, intel, vulns), Module 2 (HIBP exposure), Module 7 (alerting, outputs, reports). Module 8 (Central Asia threat feed) as built through its Stage 7: abuse cases AC-13 to AC-20 (§6) and risks TM-28 to TM-33 (§7) |
| Method | Data-flow diagram, STRIDE per element and flow, guardrail abuse cases, risk register, OWASP ASVS 4.0.3 Level 2 mapping |
| Owner | Security architect (role) |
| Related | [ARCHITECTURE.md](ARCHITECTURE.md), [DATA_MODEL.md](DATA_MODEL.md), [API.md](API.md), [DPIA.md](DPIA.md), [LIA.md](LIA.md) |

**Evidence legend.** Every mitigation states its status:

| Status | Meaning |
|---|---|
| **Implemented** | Code on `main` (path under `backend/`) and, where one exists, a test that proves it (`tests/...::test_name`). |
| **Designed (contract)** | Specified in ARCHITECTURE.md, DATA_MODEL.md or API.md; no code yet. |
| **Planned (feat/web)** | Owned by the Next.js frontend stream, being built in parallel; nothing in this repo yet. |
| **Planned (feat/deploy)** | Owned by the deployment stream (Dockerfiles, compose, K8s, CI); nothing in this repo yet. |
| **Gap** | Neither implemented nor adequately designed. Each gap has a risk ID (TM-xx) in §7. |

Paths are relative to `backend/` unless they start with `docs/`.

---

## 1. Scope and assumptions

### 1.1 In scope
- The FastAPI API (`app/main.py`, `app/api/**`, `app/security/**`), the Celery workers and beat (`app/workers/**`, `app/*/tasks.py`) and their data stores (PostgreSQL, Redis, OpenSearch, Vault, the report store).
- Outbound integrations: threat feeds (NVD, CISA KEV, abuse.ch URLhaus/MalwareBazaar/ThreatFox, AlienVault OTX, MISP, the MITRE ATT&CK bundle), Have I Been Pwned (HIBP), notification channels (Slack, SMTP, webhook, syslog CEF, Splunk HEC) and password-reset providers (Keycloak admin API, reset webhook).
- The identity provider integration (OIDC authorization code + PKCE for browsers, client-credentials bearer tokens for machine clients).
- The web frontend and the deployment platform, but only at the design level: both are being built in parallel (feat/web, feat/deploy).

### 1.2 Out of scope
- Modules 3 (brand), 4 (ASM), 5 (leak monitoring) and 6 (customer identity risk): no code exists. Their guardrails are covered at the design level in §6 and in [DPIA.md](DPIA.md) §8.
- The internal security of third-party services (IdP, HIBP, Slack, feed operators). Their compromise is modelled as a threat actor (TA-5).
- Physical security and the cloud provider's own controls.

### 1.3 Assumptions
| ID | Assumption | Consequence if false |
|---|---|---|
| A-1 | Single tenant: one organization operates the platform for itself (ARCHITECTURE §1). | Multi-tenant use needs row-level security and a new threat model. |
| A-2 | The corporate IdP enforces MFA and emits `amr` or `acr`. The API checks the claim and fails closed (`app/security/oidc.py::mfa_satisfied`, `app/api/auth.py::callback`). | Logins are denied (fail closed), not bypassed, unless `mfa_acr_values` is set too loosely. |
| A-3 | Role claims are managed in the IdP. The role map is code-reviewed config (`app/config.py::oidc_role_map`). | An IdP admin can grant SentinelCTI roles; see TM-02 and TM-03. |
| A-4 | TLS terminates at the ingress. In-cluster TLS to PG, Redis, OpenSearch and Vault is enabled in production (ARCHITECTURE §4.3). | Status: planned (feat/deploy). Plain-text traffic inside the cluster until then. |
| A-5 | Workers reach the internet only through an egress proxy with an FQDN allowlist (ARCHITECTURE §4.5). | Status: planned (feat/deploy). Until then the SSRF guard in `app/core/ssrf.py` is the only layer (TM-10). |
| A-6 | The application DB role is not the schema owner and not a superuser. Grants come from migration `migrations/versions/20261125_0001_initial_schema.py` (`GRANTS_SQL`). | If the app ran as superuser, the audit-log triggers could be disabled from the app (TM-05). |
| A-7 | HIBP returns domain-search results only for domains verified on the organization's HIBP subscription (documented in `app/exposure/hibp.py`, typed error `HibpDomainNotVerified`). | Without this external check, an in-app verification mistake could expose non-owned domains (AC-02). |
| A-8 | Production runs with `SENTINEL_ENVIRONMENT=production`, which refuses insecure settings (`app/config.py::_production_problems`). | Dev crypto, an insecure cookie, or MFA switched off could reach production. |

---

## 2. Assets and data classification

Classes follow DATA_MODEL.md: **P** public threat data, **I** internal, **PD** personal data, **SPD** sensitive personal data, **S** secret.

| ID | Asset | Where | Class | Main security property | Notes |
|---|---|---|---|---|---|
| AS-01 | Employee exposure records: email ciphertext, blind index, masked form, sensitive-breach flag, reset state | PG `exposures` | PD / SPD | C, I | AES-256-GCM via `crypto.encrypt_pii`; HMAC-SHA256 blind index; `sensitive` copies HIBP `is_sensitive` |
| AS-02 | Integration and channel secrets (feed API keys, HIBP key, Slack webhook URL, HEC token, HMAC keys, Keycloak client secret) | PG `integrations.secret_ciphertext`, `notification_channels.secret_ciphertext` | S | C | Write-only through the API; Transit or local AES-GCM ciphertext bound to a context |
| AS-03 | Key material: Vault Transit keys, local master key (dev/test), blind-index key, OIDC client secret, DB credentials | Vault, env / secret store | S | C, I | The blind-index key is a setting (`SENTINEL_BLIND_INDEX_KEY`), not a Vault key (TM-22) |
| AS-04 | Sessions: hashed session id, CSRF token, roles, email, display name, ID token | Redis (`app/security/sessions.py`) | S / PD | C, I | Raw session ids are not stored (`tests/integration/test_auth_flow.py::test_raw_session_ids_are_not_stored_in_redis`) |
| AS-05 | Audit trail: actor, action, target, IP, user agent, details, hash chain | PG `audit_log`, `audit_chain_head`; daily anchors in the report store | I / PD | I (tamper evidence), C | Insert-only; hash-chained by trigger (`app/models/ddl.py`) |
| AS-06 | Processing records (lawful basis per check) | PG `processing_records` | I | I, availability for accountability | Counts-only `result_summary` |
| AS-07 | Platform users: OIDC subject, email, display name, roles, last login | PG `users` | I / PD | C, I | |
| AS-08 | Threat intelligence: IOCs, sightings, vulnerabilities, ATT&CK catalogue | PG `iocs`, `ioc_sightings`, `vulnerabilities`, `attack_techniques`; OpenSearch | P (may contain PD: IPs, URLs) | I, TLP confidentiality | TLP stored per IOC; see TM-08 and TM-17 |
| AS-09 | Asset inventory (domains, IP ranges, software, criticality, verification state) | PG `assets`, `asset_software` | I | C (reconnaissance value), I (drives what is monitored) | Verification state is a guardrail control (AC-02) |
| AS-10 | Alerts, rules, channel configs, notifications | PG `alerts`, `alert_rules`, `notification_channels`, `notifications` | I (masked PD in exposure evidence) | I, availability | |
| AS-11 | Generated reports and audit anchors | Report store (`report_storage_dir`, PVC in dev; S3 with Object Lock designed for prod) | I | C, I | SHA-256 stored with each report |
| AS-12 | Event outbox | PG `event_outbox` | I (masked email in `exposure.detected`) | I, availability | Purged 30 days after processing |
| AS-13 | Detection pipeline availability (feeds, alerts, notifications) | Workers, Redis broker | — | A | Missed or late alerts are the main business impact |
| AS-14 | Build and release integrity (source, dependencies, images, manifests) | Git, CI, registry, cluster | — | I | Planned (feat/deploy) |

---

## 3. Threat actors

| ID | Actor | Capability | Motivation | Main targets |
|---|---|---|---|---|
| TA-1 | External attacker (internet, unauthenticated) | Reaches the ingress; phishing; credential stuffing against the IdP; scanning | Steal employee exposure data or secrets; blind the SOC; pivot through SSRF | F1, F3, AS-01, AS-02 |
| TA-2 | Poisoned or malicious threat feed (a compromised feed operator or a malicious contributor to a community feed) | Controls feed content: values, confidence, tags, TLP, descriptions | Hide its own infrastructure (allowlist abuse), flood the SOC, make the org block its own services, inject markup | F5, AS-08, AS-13 |
| TA-3 | Compromised analyst account or compromised IdP | Valid session or forged tokens with any role the IdP can assert | Bulk-read PII, change channels or rules, disable monitoring, erase traces | F1–F4, AS-01, AS-05 |
| TA-4 | Malicious insider (analyst or admin, including DB or platform operators) | Legitimate access; admin can verify assets, configure integrations and channels; operators may hold DB superuser | Profile individuals (function creep), exfiltrate emails, tamper with audit | AS-01, AS-05, AS-09 |
| TA-5 | Compromised third-party API (HIBP, abuse.ch, OTX, NVD/CISA, MISP, Slack) | Returns malicious responses; reads what we send | Inject markup or oversize payloads; harvest data sent to it | F5–F7 |
| TA-6 | Supply chain / CI | Malicious dependency, compromised CI runner or registry | Code execution in api/workers with access to keys and PII | AS-14, all |

---

## 4. Data-flow diagram and trust boundaries

```mermaid
flowchart LR
  subgraph Z0["TB-0 Internet / untrusted"]
    BR["Analyst browser"]
    SVC["Machine client<br/>(SIEM / SOAR)"]
    FEEDS["Threat feeds<br/>NVD, CISA KEV, abuse.ch, OTX, MISP, ATT&CK"]
    HIBP["Have I Been Pwned"]
    SLACK["Slack"]
  end
  subgraph Z1["TB-1 Edge (planned feat/deploy)"]
    ING["Ingress<br/>TLS, HSTS, body limit"]
  end
  subgraph Z2["TB-2 Application zone"]
    WEB["web (Next.js)<br/>planned feat/web"]
    API["api (FastAPI)<br/>BFF, RBAC, CSRF, audit"]
    WRK["workers + beat (Celery)"]
  end
  subgraph Z3["TB-3 Data zone"]
    PG[("PostgreSQL<br/>source of truth, audit")]
    RD[("Redis<br/>sessions, rate limits,<br/>broker, pub/sub")]
    OS[("OpenSearch<br/>IOC index")]
    VA[("Vault<br/>Transit, KV")]
    RS[("Report store<br/>reports, audit anchors")]
  end
  subgraph Z4["TB-4 Egress (planned feat/deploy)"]
    EGP["Egress proxy<br/>FQDN allowlist"]
  end
  subgraph Z5["TB-5 Organization services"]
    IDP["Corporate IdP (OIDC)"]
    SMTP["SMTP relay"]
    SIEM["SIEM: syslog CEF / Splunk HEC"]
    HOOK["Webhook / ITSM / reset hook"]
    KC["Keycloak admin API"]
  end
  subgraph Z6["TB-6 Build and release (planned feat/deploy)"]
    CI["CI/CD"] --> REG["Image registry"] --> K8S["Cluster"]
  end

  BR -- "F1 HTTPS, session cookie, CSRF header" --> ING
  SVC -- "F4 HTTPS, bearer JWT" --> ING
  ING -- "F2" --> WEB
  ING -- "F2 /api" --> API
  WEB -- "F2 same-origin /api" --> API
  BR -. "F3 OIDC redirects" .-> IDP
  API -- "F3 discovery, token, JWKS" --> IDP
  API -- "F9" --> PG
  API -- "F10" --> RD
  API -- "F11" --> OS
  API -- "F12" --> VA
  API -- "F13 download" --> RS
  WRK -- "F9" --> PG
  WRK -- "F10" --> RD
  WRK -- "F11" --> OS
  WRK -- "F12" --> VA
  WRK -- "F13 write" --> RS
  WRK -- "F5 / F6" --> EGP
  EGP -- "F5 pull" --> FEEDS
  EGP -- "F6 domain search" --> HIBP
  WRK -- "F7 notify" --> SLACK
  WRK -- "F7 notify" --> SMTP
  WRK -- "F7 notify" --> SIEM
  WRK -- "F7 notify / F8 reset" --> HOOK
  WRK -- "F8 reset" --> KC
```

| Boundary | Crossing flows | What crosses | Primary controls |
|---|---|---|---|
| TB-0 → TB-1/TB-2 | F1, F2, F4 | Untrusted requests, cookies, bearer tokens | TLS at the ingress (planned feat/deploy); security headers, body limit, rate limits, CSRF, RBAC (implemented) |
| TB-2 ↔ TB-5 (IdP) | F3 | Authorization codes, ID tokens, JWKS | PKCE S256, single-use `state`, constant-time `nonce` check, issuer pinning, alg allowlist (implemented) |
| TB-2 → TB-4 → TB-0 | F5, F6 | API keys out; untrusted threat data and breach data in | Secrets in headers, response size caps, no redirects, canonicalization, sanitization (implemented); FQDN egress allowlist (planned feat/deploy) |
| TB-2 → TB-0/TB-5 | F7, F8 | Alert summaries, report files, one full email per reset (webhook / Keycloak) | SSRF guard at save and send time, HMAC signatures, masking, error sanitization (implemented) |
| TB-2 ↔ TB-3 | F9–F13 | All data at rest, secrets, PII ciphertext | Least-privilege DB grants, audit triggers, envelope encryption (implemented); in-cluster TLS, NetworkPolicies (planned feat/deploy) |
| TB-6 → TB-2 | F14 | Code and images | Lockfile (`uv.lock`), ruff with flake8-bandit rules `S` (implemented); scanners, SBOM, non-root images, admission (planned feat/deploy) |

---

## 5. STRIDE analysis

Likelihood (L) and impact (I) are High, Medium or Low before mitigation. "Residual" is the rating after the listed mitigations, assuming the planned items are delivered unless the row says otherwise.

### 5.1 F1/F2: browser ↔ edge ↔ web/api

| ID | STRIDE | Threat and scenario | L | I | Mitigations and evidence | Residual |
|---|---|---|---|---|---|---|
| S-01 | S | Session hijack by stealing the cookie through XSS or network sniffing | M | H | **Implemented**: `__Host-` cookie, HttpOnly, Secure, SameSite=Lax (`app/api/auth.py::_set_session_cookie`); production refuses a non-`__Host-` name or an insecure cookie (`tests/unit/test_config.py::test_production_rejects_insecure_options`); no tokens in the browser (BFF). **Planned (feat/web)**: nonce-based CSP, no inline script. **Planned (feat/deploy)**: TLS 1.2+ and HSTS at the ingress. | Low |
| S-02 | S | Session fixation | L | H | **Implemented**: the server mints a new 256-bit id at every login (`app/security/sessions.py::create`); state is single-use (`tests/integration/test_auth_flow.py::test_state_is_single_use`). | Low |
| T-01 | T | CSRF: a hostile site makes the browser send unsafe requests | M | H | **Implemented**: session-bound `X-CSRF-Token` compared in constant time, plus an Origin/Referer allowlist (`app/security/deps.py::_check_csrf`; `tests/integration/test_http_security.py::test_unsafe_requests_need_a_valid_csrf_token`, `tests/integration/test_auth_flow.py::test_logout_requires_csrf_and_ends_session`). No CORS middleware is installed, so cross-origin reads get no CORS headers. | Low |
| T-02 | T | Open redirect through `return_to` after login | M | M | **Implemented**: same-site relative paths only (`app/api/auth.py::safe_return_to`; `tests/integration/test_auth_flow.py::test_return_to_cannot_redirect_off_site`). | Low |
| R-01 | R | A user denies an action | M | M | **Implemented**: every state change is audited in the same transaction; denials (`authz.denied`, `auth.login` denied) are written on an independent transaction (`app/core/audit.py::record_independent`; `tests/integration/test_http_security.py::test_forbidden_requests_are_audited`, `tests/integration/test_audit_log.py::test_independent_record_survives_caller_rollback`). | Low |
| I-01 | I | Error responses leak stack traces, SQL or input values | M | M | **Implemented**: uniform error envelope with request id; 500s are generic; validation errors do not echo input (`app/api/errors.py`; `tests/integration/test_http_security.py::test_unhandled_errors_are_generic`, `::test_validation_errors_do_not_echo_input`); OpenAPI/Swagger disabled in production (`app/main.py`). | Low |
| I-02 | I | Clickjacking, MIME sniffing, referrer leakage, cached sensitive responses | M | L | **Implemented**: `X-Frame-Options: DENY`, `frame-ancestors 'none'` CSP on API responses, `nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP, `Cache-Control: no-store`, HSTS on https (`app/security/middleware.py::SecurityHeadersMiddleware`; `tests/integration/test_http_security.py::test_security_headers_are_set`, `::test_hsts_is_sent_for_https_deployments`). **Planned (feat/web)**: the same headers on HTML pages. | Low |
| D-01 | D | Request flooding, oversized bodies | H | M | **Implemented**: 1 MiB body limit (`app/main.py`, `RequestBodyLimitMiddleware`; `tests/integration/test_http_security.py::test_oversized_bodies_are_rejected`); Redis fixed-window limits per session, bearer token or IP: login 10/min, write 60/min, read 300/min, export 5/min (`app/security/middleware.py::RateLimitMiddleware`; `tests/integration/test_http_security.py::test_read_rate_limit_returns_429_with_retry_after`, `::test_login_has_its_own_stricter_bucket`). **Gap**: the limiter keys on any cookie or bearer value without validating it, so random cookies evade the per-IP bucket; it fails open without Redis; behind a proxy `trusted_proxy_hops` must be set (TM-12). **Planned (feat/deploy)**: coarse ingress limits. | Medium |
| E-01 | E | Forced browsing to routes without access control | M | H | **Implemented**: every route declares `require(perm)`, `authenticated()` or `public()`; a test walks all routes and fails otherwise (`tests/integration/test_route_permissions.py::test_every_route_declares_access_control`, `::test_only_allowlisted_routes_are_public`, `::test_route_permissions_exist_in_the_matrix`). | Low |

### 5.2 F3/F4: API ↔ IdP and machine clients

| ID | STRIDE | Threat and scenario | L | I | Mitigations and evidence | Residual |
|---|---|---|---|---|---|---|
| S-03 | S | Forged or replayed ID token: `alg=none`, HS/RS confusion, unknown key, wrong audience, nonce replay | M | H | **Implemented**: asymmetric alg allowlist, JWKS with refetch on unknown `kid`, required `exp/iat/iss/aud/sub`, `azp` check for multi-audience tokens, constant-time nonce (`app/security/oidc.py`; `tests/unit/test_oidc.py::test_unsigned_token_is_rejected`, `::test_algorithm_confusion_is_rejected`, `::test_token_signed_by_unknown_key_is_rejected`, `::test_invalid_id_tokens_are_rejected`; `tests/integration/test_auth_flow.py::test_bad_nonce_or_signature_is_rejected`). | Low |
| S-04 | S | Authorization-code interception or injection; IdP mix-up | L | H | **Implemented**: PKCE S256, single-use `state` stored server-side for 10 min, discovery `issuer` must equal the configured issuer (`tests/unit/test_oidc.py::test_pkce_challenge_is_s256_of_verifier`, `::test_discovery_with_mismatched_issuer_is_rejected`; `tests/integration/test_auth_flow.py::test_unknown_state_is_rejected_and_audited`). Single configured issuer. The RFC 9207 `iss` authorization-response parameter is not checked (low value with one IdP; TM-25). | Low |
| S-05 | S | MFA bypass: the IdP issues a token without `amr`/`acr`, or with a weak `acr` | M | H | **Implemented**: login fails closed when neither `amr` ∩ configured values nor `acr` ∈ configured set; production refuses `mfa_required=false` (`app/security/oidc.py::mfa_satisfied`; `tests/integration/test_auth_flow.py::test_login_without_mfa_is_denied`, `::test_mfa_can_be_satisfied_by_acr`; `tests/unit/test_oidc.py::test_mfa_satisfied`). **Planned (feat/deploy)**: Keycloak realm with OTP required and an `amr`/`acr` mapper. | Low |
| E-02 | E | Service-token misuse: a registered machine client gets a broader role than `service_reader` from the IdP role claim, and bearer requests bypass MFA and CSRF | L | H | **Implemented**: bearer tokens are accepted only from clients listed in `oidc_service_clients` with the API audience (`tests/integration/test_http_security.py::test_bearer_token_from_unregistered_client_is_rejected`); interactive users never get `service_reader` (`tests/integration/test_auth_flow.py::test_human_login_never_receives_the_service_role`). **Gap**: `resolve_principal` maps whatever roles the token carries, so an IdP misconfiguration can give a machine client `admin` (TM-02). | Medium |
| E-03 | E | Stale privileges: a user is disabled or loses a role in the IdP but keeps a live session | M | M | **Implemented**: disabled users cannot log in (`tests/integration/test_auth_flow.py::test_disabled_user_cannot_log_in`); 30 min idle and 8 h absolute session lifetime (`::test_session_expires_after_idle_timeout`, `::test_session_has_an_absolute_lifetime`). **Gap**: roles are cached in the session; `users.is_active` is not checked per request; `SessionStore.delete_all_for_user` exists but nothing calls it (TM-03). | Medium |
| R-02 | R | Login attempts are not attributable | L | M | **Implemented**: `auth.login` success and every denial reason (invalid state, IdP error, token validation, MFA, no role, disabled) are audited (`app/api/auth.py::_deny`). | Low |
| D-02 | D | IdP or JWKS outage blocks logins; JWKS refetch storm | M | M | **Implemented**: metadata cache; JWKS refetch at most every `jwks_min_refresh_seconds`; a 503 `idp_unavailable` instead of a crash (`app/security/oidc.py`, `app/api/auth.py::login`). Residual: no break-glass account (by design). | Medium |

### 5.3 API process (authorization, input, business logic)

| ID | STRIDE | Threat and scenario | L | I | Mitigations and evidence | Residual |
|---|---|---|---|---|---|---|
| E-04 | E | Horizontal or vertical privilege escalation (viewer writes, analyst reads secrets or sensitive breaches) | M | H | **Implemented**: code-defined permission matrix (`app/security/rbac.py`; `tests/unit/test_rbac.py::test_viewer_is_read_only`, `::test_analyst_cannot_manage_secrets_audit_or_sensitive_data`, `::test_service_reader_is_limited_to_machine_read_scopes`); sensitive breaches restricted (`tests/integration/test_exposure_api.py::test_sensitive_breaches_are_restricted_without_read_sensitive`); single-tenant model, so there are no cross-tenant object references. | Low |
| T-03 | T | Injection (SQL, header, mail) through API input | M | H | **Implemented**: SQLAlchemy bound parameters; pydantic models with `extra="forbid"`, length and enum limits; SMTP header-injection check (`tests/unit/test_outbound.py::test_mailer_rejects_header_injection_and_bad_recipients`). | Low |
| T-04 | T | Workflow bypass: an exposure is closed or a risk accepted without the right role or state | M | M | **Implemented**: state machine and permission checks (`app/exposure/workflow.py`; `tests/integration/test_exposure_workflow.py::test_other_moves_are_conflicts`, `::test_accepting_risk_needs_the_accept_risk_permission`, `::test_accepted_until_must_be_within_the_next_year`, `::test_reopening_a_false_positive_is_admin_only`). | Low |
| I-03 | I | Over-exposure of employee emails to people who do not need them | M | H | **Implemented**: masked by default; full address only with `exposures:read_pii`, and each such response writes `exposure.pii_view` (`app/api/v1/exposures.py`; `tests/integration/test_exposure_api.py::test_list_returns_full_emails_to_pii_readers_and_audits_the_view`, `::test_list_masks_emails_without_read_pii`). **Gap**: holders of `read_pii` get decrypted addresses on every list page (up to 200 per page) instead of on an explicit reveal; no alert on unusual `pii_view` volume (TM-04). For sensitive exposures, `read_pii` holders without `read_sensitive` still see the full address next to "restricted" (DPIA action DA-02). | Medium |
| I-04 | I | TLP-restricted intelligence reaches consumers it should not (TLP:RED, TLP:AMBER+STRICT) | M | M | **Implemented**: most-restrictive TLP kept per IOC (`tests/integration/test_intel_sink.py::test_tlp_never_downgrades_and_defaults_to_the_source`); MISP TLP:RED only when allowed (`tests/unit/test_intel_connectors_otx_misp.py::test_misp_tlp_red_only_when_allowed_and_cursor_is_used`); reports never list TLP:AMBER+STRICT/RED values (`tests/integration/test_reports_generate.py::test_ioc_digest_counts_everything_but_withholds_restricted_tlp_values`). **Gap**: `/iocs`, `/iocs/{id}` and `/iocs/export` do not filter by TLP, so `service_reader` and viewers get every value (TM-08). | Medium |
| D-03 | D | Expensive queries and unbounded exports | M | M | **Implemented**: page size 1–200, keyset cursors (`app/api/pagination.py`); IOC export capped at 50 000 rows and rate-limited at 5/min (`app/api/v1/iocs.py::EXPORT_MAX_ROWS`; `tests/integration/test_intel_iocs_api.py::test_export_is_capped`); SSE streams end after 300 s (`app/alerting/sse.py::MAX_STREAM_SECONDS`). **Gap**: no cap on concurrent SSE streams per session (TM-24). | Low |

### 5.4 F5/F6: workers ↔ feeds and HIBP (through the egress proxy)

| ID | STRIDE | Threat and scenario | L | I | Mitigations and evidence | Residual |
|---|---|---|---|---|---|---|
| S-06 | S | DNS or TLS spoofing of a feed or HIBP | L | M | **Implemented**: HTTPS with certificate verification (httpx default); no redirects (`app/core/http.py::outbound_client`; `tests/unit/test_outbound.py::test_outbound_client_sets_user_agent_and_does_not_follow_redirects`). **Planned (feat/deploy)**: egress proxy with an FQDN allowlist. | Low |
| T-05 | T | Poisoned feed content (see AC-05) | M | M | **Implemented**: canonicalization drops non-global IPs, malformed domains and URLs (`app/intel/canonical.py`; `tests/unit/test_intel_canonical.py::test_never_returns_a_non_global_ip`, `::test_non_global_addresses_never_survive_in_urls`); allowlist at ingest and retroactively (`tests/integration/test_intel_sink.py::test_allowlisted_observations_are_not_stored`); Admiralty reliability × item confidence with decay (`app/intel/scoring.py`; `tests/unit/test_intel_scoring.py::test_documented_noisy_or_example`). **Gap**: no alert-storm limit (TM-07). | Medium |
| T-06 | T | Malicious HTML in HIBP breach descriptions | M | M | **Implemented**: `nh3` allowlist sanitizer, http(s) links only, `rel` forced (`app/exposure/catalog.py::sanitize_description`; `tests/unit/test_exposure_catalog.py::test_dangerous_markup_is_removed`; `tests/integration/test_exposure_api.py::test_descriptions_are_sanitized_html`). **Planned (feat/web)**: render only the sanitized field, under CSP. | Low |
| I-05 | I | API keys leak through URLs, error messages or logs | M | H | **Implemented**: keys sent in headers; errors scrubbed of keys and query strings (`tests/unit/test_feeds_runner_errors.py::test_error_keeps_type_and_message_but_drops_query_strings_and_the_key`, `::test_key_inside_a_url_path_and_url_encoded_forms_are_scrubbed`; `tests/integration/test_exposure_service.py::test_hibp_key_never_reaches_logs_or_records`; `tests/unit/test_intel_connectors_abusech.py::test_urlhaus_requires_a_key_and_reports_errors_without_leaking_it`). | Low |
| I-06 | I | Data sent to feed operators or HIBP reveals more than needed | L | M | **Implemented**: feed pulls send only API keys and time cursors; HIBP receives only verified domain names (`app/exposure/service.py`). | Low |
| D-04 | D | Oversized or slow responses, decompression bombs, rate-limit bans | M | M | **Implemented**: 64 MiB streamed cap on decoded bytes, timeouts, retries honouring `Retry-After` (`app/core/http.py::fetch`, `::request_with_retries`; `tests/unit/test_outbound.py::test_fetch_enforces_streamed_size_limit`, `::test_retries_honour_retry_after_on_429`); per-source advisory locks (`app/feeds/locks.py`; `tests/integration/test_feeds_runner.py::test_a_source_that_is_already_running_is_locked`); Celery soft and hard time limits of 1500 s and 1800 s (`app/workers/celery_app.py`). | Low |

### 5.5 F7/F8: workers → Slack, SMTP, webhook, SIEM and reset providers

| ID | STRIDE | Threat and scenario | L | I | Mitigations and evidence | Residual |
|---|---|---|---|---|---|---|
| S-07 | S | A receiver cannot tell genuine notifications or reset requests from forged ones | M | M | **Implemented**: webhook and reset-webhook bodies are HMAC-SHA256 signed over `timestamp + "." + body` (`tests/unit/test_outputs_channels.py::test_webhook_signs_the_exact_bytes_sent`; `tests/integration/test_exposure_reset.py::test_webhook_posts_a_signed_request_and_keeps_the_ticket_id`); syslog over TLS verifies the server certificate (`tests/integration/test_outputs_syslog.py::test_tls_verifies_the_server_certificate`). | Low |
| T-07 | T | SSRF through user-configured destinations (see AC-04) | M | H | **Implemented**: `app/core/ssrf.py` at save time and send time for channels; MISP base URL and reset destinations at use time. **Gap**: DNS-rebinding window between validation and connect for HTTP channels (TM-10); integration URLs are not validated at save time (TM-11). | Medium |
| T-08 | T | CEF / syslog injection through alert titles | M | M | **Implemented**: CEF header and extension escaping, CR/LF neutralized, RFC 5424 field sanitizing, octet counting (`app/outputs/cef.py`; `tests/unit/test_outputs_cef.py::test_header_escapes_backslash_then_pipe_and_flattens_newlines`, `::test_extension_escapes_backslash_equals_and_newlines_but_not_pipes`, `::test_rfc5424_sanitizes_hostname_and_msgid`). | Low |
| I-07 | I | Personal data leaves the platform in notifications | M | M | **Implemented**: messages are built only from alert fields; emails in free text are masked; evidence and score breakdowns are never sent (`app/outputs/messages.py`; `tests/unit/test_outputs_messages.py::test_alert_message_masks_email_addresses_in_free_text`, `tests/unit/test_outputs_channels.py::test_email_never_includes_full_addresses_from_alert_text`); exposure alert titles never contain the email (`app/alerting/templates.py`). The full address leaves only for a reset, to org-owned endpoints (`app/exposure/reset.py`). **Gap**: email recipients are not restricted to organization domains (TM-09). | Medium |
| I-08 | I | Channel secrets (Slack URL, HEC token) leak through errors or the test endpoint | M | H | **Implemented**: write-only secrets; sanitized `last_error` (`app/outputs/sanitize.py::sanitize_error`; `tests/integration/test_outputs_delivery.py::test_errors_never_store_secrets`; `tests/integration/test_outputs_channels_api.py::test_test_endpoint_never_leaks_the_slack_webhook_url`, `::test_channel_crud_keeps_secrets_write_only`); a secret is bound to its channel id as encryption context (`tests/integration/test_outputs_delivery.py::test_secret_is_bound_to_the_channel_id`). | Low |
| D-05 | D | A dead receiver causes retry storms or blocks the queue | M | M | **Implemented**: jittered backoff 30 s → 2 h, `dead` after 6 attempts, `FOR UPDATE SKIP LOCKED`, bounded sweeps (`app/outputs/delivery.py`; `tests/integration/test_outputs_delivery.py::test_retry_waits_until_due_then_goes_dead_after_six_attempts`, `::test_concurrent_sweeps_never_send_twice`). | Low |
| E-05 | E | A forged reset request takes over an employee account | L | H | **Implemented**: reset only from `triaged`, only by `exposures:reset`; the Keycloak provider sends an `UPDATE_PASSWORD` email to the account owner and ends sessions; it never sets a password itself; exact email match only (`tests/integration/test_exposure_reset.py::test_keycloak_sends_update_password_and_ends_sessions`, `::test_keycloak_only_accepts_an_exact_email_match`, `::test_reset_needs_a_triaged_exposure`). | Low |

### 5.6 F9–F13: API/workers ↔ PostgreSQL, Redis, OpenSearch, Vault, report store

| ID | STRIDE | Threat and scenario | L | I | Mitigations and evidence | Residual |
|---|---|---|---|---|---|---|
| T-09 | T | Audit-log tampering (see AC-08) | M | H | **Implemented**: triggers, grants, hash chain, chain head, `/audit/verify`, daily anchor. **Gap**: the anchor is stored next to reports, not off-platform (TM-05). | Medium |
| T-10 | T | Outbox events lost or replayed, giving missed or duplicate alerts | M | M | **Implemented**: transactional `emit`, `SKIP LOCKED`, per-handler SAVEPOINT, backoff then `parked` after 8 attempts, idempotent alert engine (`app/core/events.py`; `tests/integration/test_events.py::test_emit_is_transactional`, `::test_failing_handler_is_retried_with_backoff_then_parked`, `::test_concurrent_dispatchers_process_each_event_once`; `tests/integration/test_alerting_engine.py::test_redelivered_event_is_a_no_op`). | Low |
| I-09 | I | Database dump or backup theft exposes employee emails and secrets | M | H | **Implemented**: emails are AES-256-GCM ciphertext with a context as AAD, plus a separate-key HMAC blind index; secrets are Transit or AES-GCM ciphertext (`app/core/crypto.py`; `tests/unit/test_crypto.py::test_wrong_context_fails_to_decrypt`, `::test_tampered_ciphertext_is_rejected`, `::test_blind_index_separates_domains_and_keys`); production requires Vault (`app/config.py::_production_problems`). Residual: the blind index allows confirming guessed addresses if the blind-index key also leaks (TM-22). | Low |
| I-10 | I | Report files read outside the API | L | M | **Implemented**: storage paths confined to the root, symlink escape rejected (`app/reports/storage.py`; `tests/unit/test_reports_render.py::test_storage_rejects_paths_outside_the_root`, `::test_storage_rejects_symlinks_escaping_the_root`); download audited (`tests/integration/test_reports_api.py::test_download_is_an_audited_attachment`). **Planned (feat/deploy)**: S3 with Object Lock, encryption at rest. | Low |
| I-11 | I | Plain-text traffic inside the cluster | M | M | **Designed (contract)**: TLS to PG, Redis, OpenSearch, Vault; `opensearch_verify_tls` defaults to true (`app/config.py`). **Planned (feat/deploy)**: certificates and NetworkPolicies. | Medium until delivered |
| D-06 | D | Redis outage: sessions, rate limits, broker and SSE all fail together | M | M | **Implemented**: readiness reports Redis state (`tests/integration/test_governance_api.py::test_readiness_fails_when_redis_is_down`); the outbox survives in PG. Residual: the rate limiter fails open (TM-12). **Planned (feat/deploy)**: Redis Sentinel or a managed service with AOF. | Medium |
| E-06 | E | The app DB role rewrites history or grants itself privileges | L | H | **Implemented**: the app role has no UPDATE/DELETE/TRUNCATE on `audit_log` and no write on `audit_chain_head`; the chain trigger is `SECURITY DEFINER` (`migrations/versions/20261125_0001_initial_schema.py::GRANTS_SQL`, `app/models/ddl.py`). Residual: the app role can still UPDATE/DELETE `processing_records` (needed by the purge). | Low |

### 5.7 F14: CI/CD → registry → cluster

| ID | STRIDE | Threat and scenario | L | I | Mitigations and evidence | Residual |
|---|---|---|---|---|---|---|
| T-11 | T | Malicious or vulnerable dependency | M | H | **Implemented**: pinned `backend/uv.lock`; ruff with flake8-bandit (`S`) rules (`backend/pyproject.toml`). **Planned (feat/deploy)**: pip-audit, npm audit, Bandit, Semgrep, Trivy, CycloneDX SBOM in CI. **Gap**: no image signing or provenance (cosign/SLSA) and no admission policy in the design (TM-19). | Medium |
| T-12 | T | Compromised CI runner pushes a backdoored image | L | H | **Planned (feat/deploy)**: CI pipeline. **Gap**: same as T-11 (TM-19). | Medium |
| E-07 | E | Container breakout or lateral movement from a compromised pod | L | H | **Planned (feat/deploy)**: non-root, read-only root FS, drop ALL capabilities, seccomp `RuntimeDefault`, default-deny NetworkPolicies, Vault Kubernetes auth (client support implemented: `app/core/vault.py`; `tests/unit/test_vault.py::test_kubernetes_auth_logs_in_once_and_reuses_token`). | Medium until delivered |

---

## 6. Abuse cases

Each abuse case is tied to a guardrail from the brief. "Gaps" link to §7.

### AC-01 Platform misuse to profile arbitrary private individuals
- **Goal**: an insider (TA-4) or a compromised account (TA-3) uses SentinelCTI to look up what is known about a person by email, phone number or handle.
- **Controls**:
  - **Implemented**: no endpoint takes an email, phone number or handle as a lookup key. `/exposures` filters only by status, asset, breach and severity (`app/api/v1/exposures.py::list_exposures`); `/exposures/check` takes an `asset_id`, never free text (`app/exposure/schemas.py`). IOC types cannot be emails (`app/intel/canonical.py`; the OTX type map has no email type, `app/intel/connectors/otx.py::TYPE_MAP`).
  - **Implemented**: HIBP is queried only for verified, monitored domain assets (AC-02); every check opens a processing record with a lawful basis, enforced by DB CHECKs (`app/models/foundation.py`, constraints `lia_required`, `consent_ref_required`; `tests/integration/test_privacy.py::test_database_rejects_checks_without_a_valid_lawful_basis`).
  - **Implemented**: RBAC (`exposures:read_pii` for analysts and admins only), masking by default, `exposure.pii_view` audit (I-03).
  - **Designed (contract)**: Module 6 scores only the identifier a customer submits to the org's own service, under `consent_ref` or contract, keeps only HMACs for at most 30 days, and has no search-by-identifier API; a contract test will assert that (BACKLOG ID-03). The `processing_records.check_type` enum already reserves `identity_risk_check` and `subject_type` `identifier_hmac`.
- **Gaps**: an analyst can still page through all exposures with full addresses (TM-04); `lia_ref` on manual checks is free text (TM-27).

### AC-02 HIBP queries for non-owned domains
- **Goal**: monitor a domain the organization does not own (a competitor, a webmail provider).
- **Controls**:
  - **Implemented**: DB CHECK `hibp_requires_verified_domain` (`NOT monitor_hibp OR (type = 'domain' AND verified_at IS NOT NULL)`) in `app/models/foundation.py`; the service guard checks it again before each call (`app/exposure/service.py::is_monitorable`; `tests/integration/test_exposure_service.py::test_guard_refuses_domains_that_are_not_verified_and_monitored`, `::test_guard_refuses_non_domain_assets`; `tests/integration/test_assets_api.py::test_hibp_monitoring_requires_a_verified_domain`); unverifying disables monitoring (`::test_unverify_disables_monitoring`).
  - **Implemented**: only admins can create, verify or flag assets (`assets:write`); verification is audited with method and evidence (`app/api/v1/assets.py::verify_asset`).
  - **External control**: HIBP domain search answers only for domains verified on the subscription; a 403 becomes `HibpDomainNotVerified` (`tests/unit/test_exposure_hibp.py::test_unverified_domain_is_a_typed_error`).
- **Gaps**: verification is an admin attestation: `dns_txt` and `hibp_verified` are recorded but not checked; `evidence` is optional; no second approver (TM-01). The HIBP subscription check (`HibpClient.subscribed_domains`) exists but is not used to reconcile verified assets (TM-01).

### AC-03 Bulk exfiltration of employee emails
- **Goal**: TA-3 or TA-4 copies every exposed address out of the platform.
- **Controls**:
  - **Implemented**: `exposures:read_pii` is limited to analyst and admin; viewers and `service_reader` get masked or no data (`tests/integration/test_exposure_api.py::test_service_reader_cannot_read_exposures`); every response with full addresses writes `exposure.pii_view` with ids and count, never addresses; page size ≤ 200; read rate limit 300/min per session.
  - **Implemented**: no exposure export endpoint; reports are aggregates only, `breach_exposure` has no addresses at all (`tests/integration/test_reports_generate.py::test_breach_exposure_is_aggregates_only`); alerts, events and notifications carry the masked form only (`tests/integration/test_exposure_service.py::test_each_new_exposure_emits_detected_with_masked_email_only`, `tests/integration/test_alerting_engine.py::test_exposure_alert_evidence_holds_no_personal_data`).
  - **Planned (feat/deploy)**: forward audit to the SIEM, where a volume rule can fire.
- **Gaps**: 300 requests × 200 rows per minute is a high ceiling; there is no explicit reveal step and no in-platform alert on `pii_view` volume (TM-04).

### AC-04 SSRF via webhook, SIEM, MISP and reset destinations
- **Goal**: an admin account (compromised or malicious) points a destination at cloud metadata, Vault, Redis or another internal service.
- **Controls**:
  - **Implemented**: `validate_url` and `validate_host_port` require https (http only when explicitly allowed), reject credentials in URLs, resolve the host and reject private, loopback, link-local, multicast, reserved and extra blocked ranges, including IPv4-mapped IPv6 (`app/core/ssrf.py`; `tests/unit/test_ssrf.py::test_hostname_resolving_to_non_public_address_is_rejected`, `::test_credentials_in_url_are_rejected`, `::test_allowlisted_internal_host_is_permitted`).
  - **Implemented**: channels are validated at save and at send time (`app/outputs/channels/base.py::check_url`, `::post`; `tests/unit/test_outputs_channels.py::test_webhook_send_time_ssrf_check`, `::test_slack_send_time_ssrf_check_blocks_dns_rebinding`; `tests/integration/test_outputs_syslog.py::test_send_time_ssrf_check`); Slack accepts only `https://hooks.slack.com/services/...` (`tests/unit/test_outputs_channels.py::test_slack_rejects_anything_but_a_slack_services_url`); MISP and reset destinations are checked before use (`tests/unit/test_intel_connectors_otx_misp.py::test_misp_base_url_must_pass_the_ssrf_guard`, `tests/integration/test_exposure_reset.py::test_webhook_destination_is_ssrf_checked_at_send_time`); redirects are never followed; private hosts need the settings allowlist `SENTINEL_OUTBOUND_ALLOW_PRIVATE_HOSTS`.
  - **Implemented**: syslog connects to the address it validated, which closes the rebinding window for CEF (`app/outputs/channels/syslog.py::send`).
  - **Planned (feat/deploy)**: egress proxy with an FQDN allowlist as the second layer.
- **Gaps**: HTTP channels resolve again inside httpx after validation (rebinding window, TM-10); integration URLs (`misp`, `keycloak_admin`, `reset_webhook`) are not validated when saved (TM-11).

### AC-05 Feed poisoning
| Variant | Scenario | Controls | Gaps |
|---|---|---|---|
| Allowlist evasion | The feed spells a benign value differently (case, trailing dot, defanged, IDN, IPv4-mapped IPv6) so the allowlist misses it, or spells a malicious value so it collides with an allowlisted one | **Implemented**: one canonical form for IOCs and allowlist entries; matching on canonical values, CIDR and domain-suffix (`app/intel/canonical.py`, `app/intel/matching.py`; `tests/unit/test_intel_canonical.py::test_canonicalization_is_idempotent`, `::test_allowlist_values_are_canonicalized_by_type`; `tests/integration/test_intel_allowlist_api.py::test_create_canonicalizes_by_type`) | — |
| Alert flooding | Tens of thousands of new indicators, or indicators matching many assets, flood alerts and Slack | **Implemented**: per-fingerprint dedup inside a window, unique open-alert index (`tests/integration/test_alerting_engine.py::test_repeat_inside_the_window_increments_the_open_alert`, `::test_concurrent_events_for_one_fingerprint_create_one_alert`); notifications filtered by `min_severity`; `ioc.created` has no default rule (`app/alerting/seeds.py`) | No per-rule, per-source or global alert-rate cap; no notification digest (TM-07) |
| Poisoning aimed at the org's own infrastructure | The feed lists the org's own IPs or domains (or a shared CDN) so downstream consumers block them | **Implemented**: matches raise `ioc.asset_match` for analyst triage, not automatic blocking; analysts can mark `false_positive` and allowlist (`tests/integration/test_intel_allowlist_api.py::test_create_allowlists_matching_active_iocs`) | STIX/CSV exports and `service_reader` reads carry no "matches an org asset" flag, so a SOAR consuming the export could auto-block the org's own assets (TM-07, recommendation) |
| Confidence manipulation | The feed inflates per-item confidence or reports through many aliases | **Implemented**: confidence = noisy-OR of Admiralty reliability × item confidence with decay; one source counts once per IOC (sightings keyed by source) (`app/intel/scoring.py`; `tests/integration/test_intel_sink.py::test_corroboration_across_sources_raises_confidence`); reliability is admin-only (`feeds:configure`) | A single A-graded source can still reach 100; acceptable, review grades periodically |
| Markup and oversize | Values carry HTML or huge strings | **Implemented**: values ≤ 2048 characters, typed canonical forms, invalid observations rejected (`tests/integration/test_intel_sink.py::test_invalid_observations_are_rejected`); size caps per response | URLs keep path and query verbatim, which may hold victims' addresses (TM-17) |

### AC-06 Stored XSS via breach descriptions, IOC values or rule names
- **Controls**:
  - **Implemented**: HIBP descriptions are sanitized server-side (T-06). API responses are JSON with `nosniff` and a `default-src 'none'` CSP. Slack mrkdwn control characters are escaped (`tests/unit/test_outputs_channels.py::test_slack_escapes_mrkdwn_control_characters`); email HTML is escaped (`::test_email_sends_text_and_escaped_html_through_the_mailer`); PDF markup is escaped (`tests/unit/test_reports_render.py::test_pdf_escapes_markup_and_numbers_every_page`).
  - **Planned (feat/web)**: React escaping for IOC values, rule names and alert titles; the only HTML rendered is `breach.description` (already sanitized); nonce-based CSP with no inline script; no tokens in the browser, so XSS cannot steal a bearer token.
- **Residual**: depends on feat/web never rendering other fields as HTML. Verify in the pentest (§9).

### AC-07 CSV/formula injection; CEF and log injection
- **Implemented**: CSV cells starting with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` in IOC exports and reports (`app/api/v1/iocs.py::safe_cell`, `app/reports/render.py`; `tests/integration/test_intel_iocs_api.py::test_csv_export_is_attachment_formula_safe_and_audited`, `tests/unit/test_reports_render.py::test_safe_cell_prefixes_formula_triggers`).
- **Implemented**: CEF escaping (T-08); with the default `log_json=true`, logs are JSON lines, so a CR/LF in a value cannot forge a log line (`app/logging_config.py::JsonFormatter`); SSE frames re-serialize data as single-line JSON (`app/alerting/sse.py`); request ids are echoed only when well formed (`tests/integration/test_http_security.py::test_request_id_is_echoed_only_when_well_formed`).

### AC-08 Audit-log tampering
- **Implemented**:
  - Append-only: BEFORE UPDATE/DELETE and BEFORE TRUNCATE triggers raise; the app role has no UPDATE, DELETE or TRUNCATE (`app/models/ddl.py::AUDIT_STATEMENTS`; `GRANTS_SQL` in `migrations/versions/20261125_0001_initial_schema.py`; `tests/integration/test_audit_log.py::test_audit_log_is_append_only`).
  - Hash chain: `hash = sha256(prev_hash ‖ canonical(row))`, gapless ids assigned under a row lock on `audit_chain_head` (`tests/integration/test_audit_log.py::test_entries_form_a_gapless_hash_chain`, `::test_concurrent_writers_keep_the_chain_linear`). ARCHITECTURE §4.2 says "advisory lock"; the code uses `SELECT ... FOR UPDATE` on the head row, which gives the same serialization.
  - Verification: `/audit/verify` detects modified, deleted and truncated rows (`::test_verify_detects_a_modified_row`, `::test_verify_detects_a_deleted_row`, `::test_verify_detects_a_truncated_tail`; `tests/integration/test_governance_api.py::test_verify_endpoint_reports_chain_status`).
  - Daily anchor: head id and hash are written to `report_storage_dir/audit-anchors/<date>.jsonl` and audited as `audit.anchor` (`app/workers/tasks.py::write_audit_anchor`; `tests/integration/test_workers.py::test_audit_anchor_writes_head_hash_to_report_store`).
- **DB superuser**: a superuser can disable triggers and rewrite rows and the head consistently. Only an anchor outside the DB operator's reach detects this.
  - **Designed (contract)**: anchors to S3 Object Lock and to the SIEM.
  - **Gap**: today the anchor goes to the same writable volume as reports and is not forwarded (TM-05). Audit retention by partition rotation is not implemented (TM-06).

### AC-09 Secret leakage via logs, errors or audit
- **Implemented**: audit `details` and log extras are redacted by key name (`app/core/audit.py::redact`; `tests/integration/test_audit_log.py::test_sensitive_detail_keys_are_redacted`); integration config refuses secret-looking keys (`tests/integration/test_integrations_api.py::test_secrets_in_config_are_refused`); secrets are write-only and audited without values (`tests/integration/test_cli_secrets.py::test_load_secrets_stores_encrypted_keys_and_audits_without_values`); stored delivery errors are scrubbed (I-08); Vault errors never contain plaintext (`tests/unit/test_vault.py::test_vault_errors_raise_crypto_error_without_leaking_plaintext`); emails typed into notes are masked in the audit log (`tests/integration/test_exposure_workflow.py::test_emails_typed_into_notes_are_masked_in_the_audit_log`, `tests/integration/test_outputs_channels_api.py::test_email_recipients_are_masked_in_the_audit_log`).
- **Gap**: the JSON log formatter scrubs extras by key, but not the message text or exception tracebacks (`app/logging_config.py`). An exception whose text contains a URL with a token would be logged as is (TM-18).

### AC-10 Session, CSRF and OIDC attacks
| Attack | Control | Status / evidence |
|---|---|---|
| IdP mix-up | One issuer; discovery `issuer` pinned | Implemented (S-04). RFC 9207 `iss` not checked (TM-25) |
| `state` / `nonce` replay | `state` single-use (GETDEL) and hashed in Redis; nonce compared in constant time | Implemented (`tests/integration/test_auth_flow.py::test_state_is_single_use`, `::test_bad_nonce_or_signature_is_rejected`) |
| Code interception | PKCE S256 | Implemented (`tests/unit/test_oidc.py::test_authorization_url_carries_pkce_state_and_nonce`) |
| MFA bypass via a missing `amr` | Fail closed | Implemented (S-05) |
| Service-token misuse | Registered clients only, API audience | Implemented; role cap missing (TM-02) |
| CSRF | Session-bound token + Origin check | Implemented (T-01) |
| Session fixation and theft | Fresh id at login, `__Host-` HttpOnly cookie, idle/absolute timeouts | Implemented (S-01, S-02, E-03) |
| Logout | Server-side session deleted, IdP end-session URL returned | Implemented (`tests/integration/test_auth_flow.py::test_logout_requires_csrf_and_ends_session`, `tests/unit/test_oidc.py::test_end_session_url`) |
| Revocation | Disabled user or removed role | Gap (TM-03) |

### AC-11 Denial of service
| Vector | Control | Status / evidence |
|---|---|---|
| API flooding | Rate limits per session, token or IP; 429 with `Retry-After` | Implemented; evasion and fail-open in TM-12 |
| Large bodies | 1 MiB limit | Implemented (D-01) |
| Large upstream responses | 64 MiB streamed cap, timeouts | Implemented (D-04) |
| Notification retry storms | Backoff, `dead` after 6 attempts | Implemented (D-05) |
| Poison outbox events | `parked` after 8 attempts; other events keep flowing | Implemented (`tests/integration/test_events.py::test_one_failing_event_does_not_block_others`) |
| Long-running tasks | Celery soft and hard time limits, `acks_late`, prefetch 1 | Implemented (`app/workers/celery_app.py`) |
| Report generation | Schedules at most hourly (`app/reports/schedule.py::MIN_INTERVAL`), `MAX_ROWS` per section | Implemented (`tests/unit/test_reports_render.py::test_invalid_or_too_frequent_cron`, `app/reports/generators.py`) |
| SSE connections | 300 s lifetime; reconnect re-authenticates | Implemented; no concurrency cap (TM-24) |
| Alert storms | Fingerprint dedup only | Gap (TM-07) |

### AC-12 Rule DSL abuse
- **Goal**: an analyst (`rules:write`) writes a rule that executes code, burns CPU, or reads fields it should not.
- **Implemented**: conditions are JSON over a per-event-type field registry with typed operators; no `eval`, no regex; max depth 5, 50 leaves, 200-character strings, 100-item lists; invalid stored rules are skipped (`app/alerting/conditions.py`; `tests/unit/test_alerting_conditions.py::test_max_depth_is_five`, `::test_max_fifty_leaves`, `::test_evaluation_never_coerces_types`; `tests/unit/test_alerting_conditions_properties.py::test_evaluation_is_pure_and_total`; `tests/integration/test_alerting_engine.py::test_invalid_stored_rules_are_skipped`). The exposure context never includes the email (`tests/unit/test_alerting_conditions.py::test_build_context_for_exposure_never_includes_the_email`). Dry runs write nothing (`tests/integration/test_alerting_rules_api.py::test_dry_run_matches_scores_and_writes_nothing`). Optimistic locking on updates.
- **Residual**: an analyst can disable or narrow the default rules and so suppress detections. Rule changes are audited; review them in the monthly access review.

**Module 8 abuse cases (AC-13 to AC-20).** They are tied to the module's guardrail (ARCHITECTURE §1): only published threat information, from the admin-approved registry; no scanning, probing or logging into third-party assets; no contact with actors. The module's flows (ARCHITECTURE §3.1a–§3.1g) are not drawn in §4; their trust boundaries are the source fetchers, the local LLM, the media sandbox, Tor and Telegram, each covered below. Every case gives the threat (**Goal**), the controls as built with file and test references (**Implemented**), what is left (**Residual**, with a TM id in §7 where it needs tracking) and the **Owner action**, if any. AC-18 was written with Stage 6 and updated in Stage 7; the others were added in Stage 7. Points that depend on a lawyer refer to the open questions in LEGAL_QUESTIONS.md (the questionnaire of 2026-12-02, kept with the module plan outside this repository; DPIA §8.2.11 lists them per country). This document states no legal conclusion.

### AC-13 Feed poisoning and disinformation (Module 8)
- **Goal**: a hostile, compromised or careless source plants false reports so that the platform stores, alerts on or publishes them: a fabricated breach of a named organisation, an inflated severity, text stuffed with country terms to enter the regional feed, the organisation's own hosts listed as indicators, or many copies of one claim made to look independent.
- **Implemented**:
  - Only registered sources run: each needs `regional:configure`, a `legal_ref` and an approver, is created disabled, and carries an Admiralty reliability grade and a `source_family` (`app/regional/registry.py`; `tests/integration/test_regional_api.py::test_admin_registers_a_disabled_source_with_profile_and_lawful_basis`, `::test_approving_a_candidate_creates_a_disabled_source`, `::test_source_routes_follow_the_permission_matrix`).
  - Region filter: only dictionary evidence counts (keyword terms never do); below the borderline an item is deleted and tombstoned; a borderline item goes to review unless the model confirms it (`app/regional/pipeline/region.py`; `tests/integration/test_regional_pipeline.py::test_an_irrelevant_item_is_deleted_and_tombstoned_and_not_stored_again`, `::test_borderline_without_the_llm_needs_review_and_still_gets_an_incident`).
  - Corroboration counts families, not copies: confidence is a noisy-OR over the best item of each independent `source_family`, and a claim stays a claim until a non-claim source joins (`app/regional/pipeline/cluster.py`; `::test_near_duplicates_cluster_and_confidence_counts_independent_families`, `::test_a_claim_stays_a_claim_until_a_non_claim_source_joins`).
  - Indicators: only defanged IOCs reach the indicator store, at confidence 30; plain hosts such as a victim's domain stay mentions; news never feeds the vulnerability store (unknown CVEs are looked up at NVD) (`app/regional/pipeline/extract.py`; `::test_defanged_iocs_go_to_the_indicator_store_and_victim_domains_do_not`). An asset match raises `regional.asset_match` for triage, never an automatic action, and only for verified assets (`::test_asset_match_only_for_verified_assets`).
  - Publication takes the most restrictive of the matrix, the source policy, the settings, a `review` cap for Telegram sources and `never` for ransomware.live and onion sources; a claim from one family always needs review (`app/regional/publish/policy.py`; `tests/unit/test_regional_publish_policy.py::test_matrix_covers_every_cell`, `::test_most_restrictive_wins`, `::test_telegram_sources_are_never_auto`, `::test_ransomwarelive_and_onion_sources_lock_the_incident`). AC-20 covers what a post may say.
- **Residual**: while publishing is on, a compromised A- or B-graded source can still get a false non-claim report posted without a human (matrix `auto`), and the platform cannot tell a well-written fabrication from a real report. Analysts curate the region dictionary (`regional:dictionary`, audited), so a careless edit changes what counts as regional.
- **Owner action**: grade sources conservatively, and review the grades and the `source_family` of aggregators periodically; keep publishing off until the conditions of AC-20 are met.

### AC-14 Prompt injection through text and images (Module 8)
- **Goal**: text in a collected report, or text drawn into an image, instructs the local model to change its answer: mark a report relevant, raise the severity, name a country, a victim or a domain, or write a misleading Uzbek summary that is then posted.
- **Implemented**:
  - The model is off by default (`regional_settings.llm.enabled`) and only sees stored, masked text cut to about 4,000 characters. The prompt holds rules only, the item sits in one `<data>` block whose tags are neutralized, and the answer must match a JSON schema with closed enums (`app/regional/llm/prompts.py`, `app/regional/llm/validate.py`; `tests/unit/test_regional_llm.py::test_prompt_injection_cannot_leave_the_data_block_or_change_the_schema`, `::test_input_is_truncated_to_about_4000_characters`, `::test_output_rejects_extra_keys_and_bad_values`). The live evaluation handled 3 of 3 injection snippets (docs/REGIONAL_LLM_EVAL.md).
  - Post-validation: countries without evidence in the input are dropped; a summary is dropped when it is mostly Cyrillic, names another country, carries a CVE, IP or domain that is not in the input, or falls outside 20–600 characters (`::test_a_foreign_country_is_dropped`, `::test_bad_summaries_are_rejected_with_a_reason`; `tests/integration/test_regional_pipeline.py::test_post_validation_drops_a_foreign_country_and_a_bad_summary`). Vision answers are checked against the OCR text (`app/regional/media/vision.py`; `tests/unit/test_regional_media.py::test_vision_keeps_only_what_the_ocr_text_supports`, `::test_vision_descriptions_are_dropped_when_they_overreach`).
  - The model cannot act: it has no tools, and `ollama-proxy` passes only `POST /api/chat`, `GET /api/tags` and `GET /api/version` with a body cap, so no model can be pulled, created, deleted or pushed (`app/regional/llm/gateway.py`; `tests/unit/test_regional_llm.py::test_gateway_forwards_only_the_allowlist`, `::test_gateway_caps_the_body`).
  - What an answer can reach is bounded: an LLM summary is posted only after an analyst approved the publication, or with the admin opt-in `publishing.auto_llm_summary` (off); otherwise the template summary built from the structured fields is used (`tests/unit/test_regional_publish_policy.py::test_llm_summaries_need_a_review_or_the_opt_in`; `tests/integration/test_regional_publish.py::test_unreviewed_posts_use_the_template_unless_approved_written_by_an_analyst_or_opted_in`). The model cannot clear the claim flag, and the KEV floor still applies (`app/regional/pipeline/classify.py::merge_llm`).
  - Gates: Telegram text and images reach a model only with `telegram_content_allowed` and a legal reference; onion content never does; neither do images with personal data (`app/regional/llm/gate.py`; `tests/unit/test_regional_llm.py::test_telegram_gate`; `tests/integration/test_regional_pipeline.py::test_telegram_items_never_reach_the_llm_without_flag_and_legal_ref`; `tests/integration/test_regional_darkweb.py::test_an_onion_run_stores_a_masked_claim_that_never_reaches_an_llm`; `tests/integration/test_regional_media.py::test_telegram_images_never_reach_the_llm_without_the_legal_basis`, `::test_an_image_shared_with_an_onion_item_never_reaches_the_llm`, `::test_personal_documents_never_reach_the_llm_and_their_file_goes_at_once`).
- **Residual**: within the schema, an injection can still set the category, raise or lower the severity, add sectors, mark an item a claim, and move a borderline item to relevant or a relevant one to review. The template summary of an auto-published incident carries that category and severity, and a severity of `high` or above turns a digest line into an immediate post (TM-29).
- **Owner action**: switch the LLM on only after reading docs/REGIONAL_LLM_EVAL.md and accepting TM-29; keep `publishing.auto_llm_summary` off.

### AC-15 Malicious media (Module 8)
- **Goal**: an image attached to a report exploits the image decoder or OCR (a crafted JPEG, PNG or WebP, a decompression bomb, a polyglot carrying a ZIP), exhausts the worker, or reaches users: the platform serving a third-party image and the personal data in it.
- **Implemented**:
  - Off twice: the switch `regional_settings.media.enabled` (admin, audited) and the opt-in `media-worker` (compose profile `media`, Kubernetes replicas 0); while off, no image URL is kept and nothing is fetched (`app/regional/media/policy.py`; `tests/integration/test_regional_media.py::test_with_media_off_the_sink_keeps_no_image_urls`, `::test_intake_with_media_off_fetches_nothing_and_drops_the_urls`, `::test_media_settings_default_off_and_changes_are_audited`).
  - Intake: at most 4 https URLs per item on the source's own or allowed hosts (Telegram: `cdn1`–`cdn5.telesco.pe` only; never onion, MTProto, GDELT or ransomware.live), fetched through the host-pinned fetcher with a 5 MB cap while streaming; JPEG, PNG or WebP only, by Content-Type and magic bytes, with no trailing data or appended ZIP (`app/regional/media/intake.py`; `tests/unit/test_regional_media.py::test_wrong_magic_polyglots_and_trailing_data_are_refused`, `::test_files_over_five_megabytes_are_refused_before_anything_else`; `tests/integration/test_regional_media.py::test_wrong_types_and_polyglots_never_reach_the_quarantine`, `::test_an_image_over_five_megabytes_is_cut_off_while_streaming`, `::test_onion_and_mtproto_sources_never_fetch_images`).
  - Sandbox: decoding and OCR run in a child process (`python -I`) with rlimits (address space, CPU time, wall clock, bytes written, open files, no core dumps), a minimal environment without secrets and closed stdin. Pillow opens exactly the announced format with a 40 MP limit and bomb warnings raised as errors; only the pixels are copied into a new PNG, and the original is deleted (`app/regional/media/sandbox.py`, `app/regional/media/decode.py`; `tests/unit/test_regional_media.py::test_decompression_bombs_and_oversized_pixel_counts_are_refused_unread`, `::test_the_decoder_only_accepts_the_announced_format`, `::test_the_wall_clock_kills_a_slow_decode`, `::test_the_cpu_rlimit_kills_a_busy_child`, `::test_the_address_space_rlimit_stops_a_memory_hog`, `::test_the_child_gets_a_minimal_environment`, `::test_exif_gps_is_stripped_and_the_orientation_applied`).
  - Isolation and exposure: Tesseract exists only in the `media-worker` image, which reaches only the data stores, DNS and the egress proxy (Compose: its own `media-egress` network). The quarantine is never served: the API returns derived fields only, and every file is deleted within 7 days (`app/regional/media/purge.py`; `tests/integration/test_regional_media.py::test_item_and_incident_detail_show_derived_media_fields_only`, `::test_the_media_worker_purge_enforces_deadlines_and_sweeps_orphan_files`).
- **Residual**: Pillow, libwebp and Tesseract remain exploitable code. The sandbox limits an exploit, but an escape lands in the media worker, which holds database credentials. Analysis has not run on real images (BACKLOG RG-05b).
- **Owner action**: keep image analysis off until the live check RG-05b; rebuild the `media-worker` image for security updates (CI scans it with Trivy).

### AC-16 SSRF through source configs (Module 8)
- **Goal**: an admin account (compromised or malicious) or a hostile page uses a source's configuration, a redirect, an `og:image` or an enclosure URL to make a worker request internal services (cloud metadata, Vault, Redis, the API) or hosts outside the registry.
- **Implemented**:
  - Configs are validated on save: rss and html URLs must be public https URLs that resolve to public addresses; unknown and secret-looking keys are refused without echoing values; Telegram usernames follow Telegram's pattern; onion addresses must be v3 and are never resolved (`app/regional/connector_configs.py`; `tests/unit/test_regional_connector_configs.py::test_rss_and_html_take_a_public_https_url`, `::test_urls_must_resolve_to_public_addresses`, `::test_rss_rejects_bad_urls_and_unknown_keys`, `::test_secret_looking_keys_are_refused_without_echoing_values`, `::test_onion_needs_a_v3_address_and_is_never_resolved`). Sources need `regional:configure` (admin) and every change is audited (`tests/integration/test_regional_api.py::test_source_routes_follow_the_permission_matrix`).
  - Every request: https on port 443 only, no user-info, the host pinned to the config's URL hosts plus `allowed_hosts` (or an API connector's fixed host), `app.core.ssrf.validate_url` right before the request, redirects by hand (at most 3, same host, each one checked again), no cookies (`app/regional/fetch.py`; `tests/unit/test_regional_fetch.py::test_only_registered_https_hosts_are_fetched`, `::test_a_host_resolving_to_a_private_address_is_refused`, `::test_a_redirect_to_another_host_is_refused_and_never_followed`, `::test_config_hosts_cover_the_url_and_the_allowed_hosts`). Image URLs go through the same fetcher (`tests/integration/test_regional_media.py::test_intake_never_leaves_the_pinned_hosts`, `::test_a_redirect_to_another_host_is_refused`), and the `html` connector follows only listed article URLs on its pinned hosts.
  - The LLM URL is operator configuration (environment) and is still checked (`tests/unit/test_regional_llm.py::test_ollama_url_is_operator_config_but_still_checked`); `app.core.ssrf` refuses `.onion` names before any lookup (AC-18).
  - Second layer: in Kubernetes the regional and media workers reach the internet only through the egress proxy, whose list is generated from the enabled sources (`app/regional/egress.py`; `tests/integration/test_regional_egress.py::test_allowlist_holds_enabled_source_hosts_and_only_the_api_hosts_in_use`).
- **Residual**: as in AC-04, httpx resolves the host again after the check, which leaves a DNS-rebinding window (TM-10); Docker Compose has no egress enforcement, so there only the in-process checks apply. An admin can still register any public host, which is the registry's purpose: approval and audit are the control.
- **Owner action**: none beyond TM-10 (run production behind the egress proxy).

### AC-17 Bot token or Telegram session leak (Module 8)
- **Goal**: steal the channel bot's token (to post anything to the organisation's channel), or the MTProto session string and API credentials (to act as the dedicated Telegram account), through logs, errors, audit rows, API responses, the database or the login flow.
- **Implemented**:
  - Bot token: the Vault Transit-encrypted secret of the `telegram` channel. It appears only in the request path, which `redact_url` masks (`/bot***`), and it is scrubbed from errors (`sanitize_error(secrets=[token])`) and from `httpx`/`httpcore` log records; the channels API never returns it (`app/outputs/channels/telegram.py`, `app/core/http.py::redact_url`; `tests/unit/test_outputs_telegram.py::test_the_token_never_leaks_from_exceptions_logs_or_redaction`, `::test_secret_must_be_a_bot_token`; `tests/integration/test_regional_publish_api.py::test_telegram_channel_through_the_channels_api_never_leaks_the_token`). `make load-secrets` reads it from `.env` and creates the channel disabled.
  - MTProto: api_id/api_hash (integration `telegram_mtproto`) and the session string (integration `telegram_session`) are Vault-encrypted. The login is interactive (`make telegram-login`): the phone number, the code and the 2FA password are read with `getpass` and are never stored or printed. Status responses and errors never carry the secrets, and `make telegram-logout` logs out on Telegram and deletes the session, even when Telegram is unreachable (`app/regional/telegram/login.py`; `tests/integration/test_regional_telegram.py::test_login_stores_only_the_encrypted_session_and_prints_no_secret`, `::test_random_secrets_never_leak_into_logs_errors_audit_or_responses`, `::test_telegram_status_reports_state_without_secrets`, `::test_logout_deletes_the_session_even_when_telegram_is_unreachable`; `tests/unit/test_regional_telegram.py::test_api_credentials_round_trip_and_never_show_the_hash`).
  - Inside the platform the session cannot be used to send, join or read members: the request allowlist refuses it (AC-19).
- **Residual**: whoever holds Vault decrypt rights, or the memory of a running worker, can read both secrets. A stolen session string works outside the platform with full rights on the dedicated account until it is logged out, and a stolen bot token can post to the channel until it is revoked; neither expires on its own (TM-33).
- **Owner action**: use a dedicated account on an organisation SIM with a 2FA password (Q7.2 in LEGAL_QUESTIONS.md asks who answers for it). On suspicion: `make telegram-logout`, end the session in the Telegram app's device list, revoke the bot token with BotFather, then `make load-secrets` with the new token.

### AC-18 Tor DNS leak and clearnet fallback (Module 8, Stage 6)
- **Goal**: make the onion reader reveal which leak sites the organisation reads, or reach a site outside Tor: an onion name sent to a DNS resolver, a request that leaves through the normal network when Tor is down, a redirect or link to a clearnet host, or a misconfigured worker.
- **Implemented**:
  - Remote resolution only: the client accepts only a `socks5h://` proxy and builds httpx with that one SOCKS transport and `trust_env=False` (environment proxies ignored), so the onion name travels inside the SOCKS5 CONNECT and Tor resolves it. The test runs the real httpx/httpcore/socksio stack against a local fake SOCKS server with `socket.getaddrinfo` patched to fail and asserts address type 3 with the onion name and no lookup (`app/regional/darkweb/client.py`; `tests/unit/test_regional_darkweb.py::test_tor_resolves_the_onion_name_and_this_process_never_looks_it_up`).
  - No fallback: no proxy, a malformed proxy or Tor down fails the run (`TorUnavailable`), even with `HTTP(S)_PROXY`/`ALL_PROXY` set (`::test_tor_down_fails_the_run_and_nothing_else_is_tried`; `tests/integration/test_regional_darkweb.py::test_a_run_outside_the_darkweb_worker_fails_without_contacting_anything`).
  - The host is checked before anything else: only v3 onion names, never IP literals, v2 names, ports or user-info (`tests/unit/test_regional_darkweb.py::test_non_v3_hosts_are_refused_before_any_socket_or_lookup`, `::test_the_host_is_checked_before_the_proxy`); only the configured paths are requested, redirects are refused and links are never read (`::test_only_the_listed_paths_are_ever_requested`, `::test_redirects_are_refused_and_never_followed`, `::test_listings_become_claims_without_the_victim_in_title_or_links`).
  - Tor refuses clearnet destinations (`SocksPort 0.0.0.0:9050 OnionTrafficOnly`, `SafeSocks 1`, `ClientOnly 1`; no DNSPort, ControlPort, TransPort, NATDPort or HTTPTunnelPort) (`deploy/tor/torrc`; `tests/unit/test_deploy_darkweb.py::test_torrc_allows_onion_traffic_only_and_opens_no_other_port`).
  - Network isolation: in Docker Compose the darkweb worker is on the internal networks `darkweb` and `data` only, so it has no route out and Docker 26+ does not forward its DNS queries; in Kubernetes its egress policy allows tor:9050 and the two data stores, a label removes it from `allow-dns`, and `dnsPolicy: None` with nameserver 127.0.0.1 makes lookups fail (`tests/unit/test_deploy_darkweb.py::test_the_darkweb_worker_has_no_app_network_and_no_route_out`, `::test_the_darkweb_worker_may_reach_tor_and_its_two_data_stores_only`, `::test_the_darkweb_worker_pod_cannot_resolve_names_and_finds_tor_by_service_variables`). Since Stage 7 the `tor` pod has no DNS either (RG-06c): the same label and `dnsPolicy`, and a torrc that names no host, so nothing in Tor needs a lookup (`deploy/k8s/base/tor.yaml`; `::test_torrc_names_no_host_so_tor_needs_no_dns`, `::test_tor_is_off_by_default_non_root_and_has_its_service`, `::test_every_other_pod_keeps_dns`).
  - Only the darkweb worker runs onion sources: the scheduler and manual runs send them to `sentinel.darkweb.pull`, the regional task refuses them, and no other compose service consumes the `darkweb` queue or knows the proxy URL (`tests/integration/test_regional_darkweb.py::test_onion_sources_run_only_on_the_darkweb_worker`, `::test_the_scheduler_sends_onion_sources_only_to_the_darkweb_queue`; `tests/unit/test_deploy_darkweb.py::test_no_other_service_consumes_the_darkweb_queue_or_knows_the_proxy`).
  - No other component resolves onion names: `app.core.ssrf` refuses `.onion` before any lookup (RFC 7686 §2), which covers webhooks, the web fetcher and image intake (`tests/unit/test_ssrf.py::test_onion_names_are_refused_without_a_lookup`); `egress-allowlist` never lists onion hosts (`tests/integration/test_regional_darkweb.py::test_onion_hosts_never_enter_the_egress_allowlist`).
  - Errors never name the onion host or a path (they reach `feed_runs.error` and the `feed.failed` event): `tests/unit/test_regional_darkweb.py::test_error_statuses_fail_without_naming_the_site`, `::test_unexpected_errors_never_carry_library_text`.
  - Runtime check: `make darkweb-check` (`app/regional/darkweb/check.py`) inside the running worker asserts that a direct TCP connection to 1.1.1.1:443 fails, `example.com` does not resolve and Tor refuses a clearnet CONNECT (`tests/unit/test_regional_darkweb.py::test_the_check_exits_non_zero_unless_all_three_pass`, `::test_tor_must_refuse_a_clearnet_host`).
- **Residual**:
  - The isolation is only as good as its enforcement: Docker before 26.0 forwarded DNS from internal networks (CVE-2024-29018), and Kubernetes NetworkPolicies need a CNI that enforces them. `make darkweb-check` detects both; it has not been run yet (owner, BACKLOG RG-06a).
  - Debian trixie ships Tor 0.4.9.15 while upstream stable is 0.4.9.17 (REGIONAL_PLAN §A); the image follows Debian security updates only. Rebuild it regularly.
  - That Tor bootstraps without DNS rests on torrc(5) of the packaged 0.4.9.15: the directory authorities and fallback directories are compiled in as IP addresses, and the name-resolving options (`Address`, `ServerDNS*`) are server options. It was not observed, because Tor was never started here. If a first start does not reach "Bootstrapped 100%", give the `tor` pod `allow-dns` back (remove its label and `dnsPolicy`); never give the worker DNS.
  - The reader's HTTP fingerprint (User-Agent `SENTINEL_DARKWEB_USER_AGENT`, header order) can tell a leak-site operator that an automated client reads the listing. It reveals nothing about the organisation beyond the visit itself, which Tor anonymises.
- **Owner action**: before the first onion source, the lawyer's view on reading leak sites (L6 and L11 in LEGAL_QUESTIONS.md; BACKLOG RG-06b); then one run of the darkweb profile with `make darkweb-check` and a look for "Bootstrapped 100%" in the tor log (RG-06a); rebuild the tor image regularly (RG-06c, TM-31).

### AC-19 Telegram account ban (Module 8)
- **Goal**: Telegram restricts or bans the dedicated reading account or the bot because the platform's traffic looks like abuse (bulk reads, joins, floods) or breaches Telegram's terms. Reading or publishing stops, and the organisation may lose the account's number.
- **Implemented**:
  - Web preview first: `telegram_web` needs no account at all; MTProto is chosen per source, for channels without a preview (`app/regional/connectors/telegram_web.py`, `app/regional/connectors/telegram_mtproto.py`).
  - A read-only, minimal client: every request is checked against the allowlist before it is sent (no joins, no sending, no participant or contact reads), updates are off, connecting asks for nothing else, and groups are never read (`app/regional/telegram/allowlist.py`, `app/regional/telegram/client.py`; `tests/unit/test_regional_telegram.py::test_forbidden_requests_raise_and_nothing_is_sent`, `::test_connect_never_asks_for_getme_or_update_state`, `::test_groups_are_never_read`; `tests/integration/test_regional_telegram.py::test_an_invite_link_source_fails_with_invite_join_not_implemented`).
  - Low volume: one client per deployment (a process slot and an advisory lock), at most 100 messages per run, each source at most every 15 minutes (`app/regional/schemas.py::MIN_INTERVAL_SECONDS`). A flood wait of up to 60 s is slept; a longer one fails the run and pauses the source until the wait is over (`tests/integration/test_regional_telegram.py::test_only_one_mtproto_client_at_a_time`, `::test_a_long_flood_wait_pauses_the_source_until_the_wait_is_over`; `tests/unit/test_regional_telegram.py::test_short_flood_waits_are_slept_through`, `::test_long_flood_waits_fail_with_a_retry_time`).
  - The bot posts only to channels marked `regional_feed`, at most one message per second per chat, honours a 429's `retry_after`, and dead-letters after the maximum attempts (`app/regional/publish/sender.py`; `tests/integration/test_regional_publish.py::test_throttle_spaces_messages_per_chat`, `::test_429_honours_retry_after_and_holds_the_chat`, `::test_dead_letter_after_max_attempts_with_a_sanitized_error`).
  - A ban loses no stored data: the runs fail and emit `feed.failed`, which an alert rule can now target by source key (ARCHITECTURE §3.1g).
- **Residual**: Telegram's terms on automated access and on AI use of its content are open lawyer questions (L7: Q7.1–Q7.5 and Q7.8 in LEGAL_QUESTIONS.md; reading the web preview with a program is Q7.1). The owner allowed the MTProto login before the answer (2026-12-02) and accepted the risk of a ban (TM-30). Telegram can also restrict an account for reasons the platform cannot see.
- **Owner action**: an organisation SIM for the dedicated account (Q7.2); keep the Telegram→LLM gate closed until L7 is answered (BACKLOG RG-10); add an alert rule on `feed.failed` for the Telegram source keys.

### AC-20 Publishing a false claim, including victim naming (Module 8)
- **Goal**: the organisation's channel posts something false or harmful: an unverified ransomware claim presented as fact, a named organisation that was not breached, a wrong severity or country, personal data, a link to leaked data, or text written by an attacker.
- **Implemented**:
  - Publishing is off by default and has its own admin switch (audited); switching it on posts only incidents seen afterwards or approved by an analyst, never the backlog (`app/regional/publish/sender.py`; `tests/integration/test_regional_publish_api.py::test_publishing_switch_is_off_by_default_admin_only_and_audited`; `tests/integration/test_regional_publish.py::test_publishing_disabled_sends_nothing_but_the_queue_still_works`, `::test_backlog_before_enabling_and_alert_only_channels_are_skipped`).
  - Only confirmed incidents, under the most restrictive decision: rejected, irrelevant and borderline incidents are not posted; a claim from one family needs review; claims carry a claim label and `auto_labeled` posts an "unverified" label; Telegram sources are capped at review; ransomware.live and onion incidents are never published, even when approved; an incident with a personal-data image is capped at review (`app/regional/publish/policy.py`; `tests/integration/test_regional_publish.py::test_rejected_irrelevant_and_borderline_incidents_are_not_posted`, `::test_telegram_items_are_only_published_after_review`, `::test_ransomwarelive_items_are_never_published_even_when_approved`; `tests/integration/test_regional_media.py::test_an_incident_with_a_personal_data_image_is_capped_at_review`).
  - Victim naming: only with `victim_disclosure = named` (set by `regional:review`, audited) **and** an A–B source or two independent source families; otherwise the post gives sector and country, and a summary that contains the claimed victim is replaced by the template summary (`tests/unit/test_regional_publish_policy.py::test_victim_is_named_only_with_named_disclosure_and_strong_evidence`; `tests/unit/test_regional_publish_render.py::test_victim_is_shown_only_when_given`).
  - Content: the incident title is never posted; unreviewed posts carry the template summary (AC-14); all text is escaped, and URLs, IPs and domains are defanged; at most one link, never to onion, ransomware.live or download URLs (`app/regional/publish/render.py`; `tests/unit/test_regional_publish_render.py::test_hostile_input_stays_valid_and_within_the_limit`, `::test_body_urls_domains_and_ips_are_defanged`, `::test_onion_download_and_unsafe_urls_are_never_linked`).
  - Human control: a review queue with approve, reject, never and summary edits, all audited; updates go out as replies when the severity rises or a claim is confirmed; a publication log kept for 730 days (`app/api/v1/regional.py`; `tests/integration/test_regional_publish_api.py::test_approve_reject_and_never`, `::test_edit_summary_is_masked_audited_and_kept_as_analyst_text`, `::test_publication_log`; `tests/integration/test_regional_publish.py::test_significant_update_is_a_reply_to_the_post`).
- **Residual**:
  - There is no correction or retraction flow: the platform cannot edit, delete or correct a sent post; an admin can only do it by hand in Telegram (TM-28, BACKLOG RG-14).
  - An `auto` incident (an A–B source, or two families) is posted without a human; the evidence rules lower the chance of a false claim but do not exclude it (AC-13).
  - Naming an organisation in a claim, the "unverified claim" label, the channel's status and any duty to notify an authority are open lawyer questions (L3, L4, L5, L8, Q7.6 and Q7.7 in LEGAL_QUESTIONS.md; per country in DPIA §8.2.11). This document draws no legal conclusion from them.
  - The Uzbek wording of posts and digests awaits a native speaker's review (BACKLOG RG-03a).
- **Owner action**: keep publishing off until the lawyer has answered L3, L4, L5, L8, Q7.6 and Q7.7, the wording is reviewed (RG-03a) and a correction procedure is decided (RG-14); then the one smoke post, with consent (RG-03b).

---

## 7. Risk register

Rating = likelihood × impact on a 3-point scale (1 Low, 2 Medium, 3 High): 1–2 Low, 3–4 Medium, 6 High, 9 Critical. Owners are roles.

| ID | Risk | L | I | Rating | Treatment (action) | Owner | Status |
|---|---|---|---|---|---|---|---|
| TM-01 | Asset verification is an admin attestation: `dns_txt`/`hibp_verified` are not checked, evidence is optional, no second approver. A non-owned domain could be marked verified (guardrail breach for Modules 2–4). HIBP's own verification limits impact for Module 2. | 2 | 3 | High | Implement a DNS TXT challenge; reconcile `hibp_verified` with `GET /subscribeddomains`; require evidence and a second admin for `manual_approval`; alert on `asset.verify`. | Backend lead | Open |
| TM-02 | Machine clients get any role their token carries, including `admin`, with no MFA or CSRF. | 1 | 3 | Medium | Cap service principals to `service_reader` unless the client id is in an explicit per-client role allowlist; audit-log every bearer write. | IAM owner / backend lead | Open |
| TM-03 | No session revocation on deactivation or role removal; roles cached for up to 8 h; `delete_all_for_user` unused. | 2 | 2 | Medium | Check `users.is_active` (cached briefly) per request; add an admin "revoke sessions" action and call it on deactivation; consider shorter absolute lifetime for admins. | Backend lead | Open |
| TM-04 | `read_pii` holders receive decrypted emails on every list page; no in-platform volume alert on `exposure.pii_view`. | 2 | 3 | High | Mask by default for everyone; add a per-exposure reveal endpoint (audited, with a reason); daily per-user reveal cap; system alert rule on `pii_view` volume. | Backend lead, DPO | Open |
| TM-05 | Audit anchors are written to the report volume only; a DB superuser who also controls that volume can rewrite history undetected. | 1 | 3 | Medium | Send the daily anchor to the SIEM (CEF) and to S3 Object Lock; alert when `verified=false`. | Platform lead | Designed, open |
| TM-06 | Audit-log retention is not enforced (no partition rotation); IP and user agent (PD) kept beyond policy. | 3 | 1 | Medium | Monthly partitions, archive to WORM after 1 year, drop after 2555 days per `retention_policies.audit_log`; anchor before rotation. | Platform lead, DPO | Designed, open |
| TM-07 | No alert-storm control; exports carry no "own asset" flag for downstream automation. | 2 | 2 | Medium | Per-rule and per-source alert-rate caps with a single "storm" meta-alert; notification digests; add `matches_org_asset` to STIX/CSV exports. | Backend lead (alerting) | Open |
| TM-08 | TLP not enforced on `/iocs` reads and exports; TLP:RED reaches `service_reader` and viewers. | 2 | 2 | Medium | Filter or redact TLP:RED/AMBER+STRICT for `service_reader` and exports; add a `iocs:read_restricted` permission. | Backend lead (intel) | Open |
| TM-09 | Email channel recipients are not restricted to organization domains; reports can list TLP:AMBER values. | 2 | 2 | Medium | Setting `SENTINEL_EMAIL_RECIPIENT_DOMAINS` enforced at save and send; block report attachments to external recipients. | Backend lead (outputs) | Open |
| TM-10 | DNS-rebinding window for HTTP channels between `validate_url` and connect. | 1 | 3 | Medium | Require `outbound_proxy_url` in production (egress proxy blocks private ranges) or pin the validated address in a custom transport. | Platform lead | Planned (feat/deploy) |
| TM-11 | Integration destination URLs (`misp`, `keycloak_admin`, `reset_webhook`) are SSRF-checked only at use time. | 1 | 2 | Low | Validate URL fields in `PUT /integrations/{name}` too. | Backend lead | Open |
| TM-12 | Rate-limit evasion with random cookie or bearer values; fail-open without Redis; client IP wrong if `trusted_proxy_hops` is unset. | 2 | 2 | Medium | Key unauthenticated requests on IP; add a per-IP ceiling for all buckets; set `trusted_proxy_hops` in deploy; ingress limits. | Backend lead, platform lead | Open |
| TM-13 | Production config check misses default DB credentials, a missing egress proxy and a static Vault token. | 1 | 2 | Low | Extend `_production_problems`. | Backend lead | Open |
| TM-14 | No step-up re-authentication for high-risk actions (secrets, bulk reset, retention, asset verification); users cannot list or end their own sessions (ASVS 3.3.4, 3.7.1). | 2 | 2 | Medium | Require a fresh `auth_time` (≤ 15 min) or `max_age` re-login for admin writes; add a session list and "log out everywhere". | Backend lead | Open |
| TM-15 | No tooling for data-subject requests: locating an employee's exposures needs ad hoc SQL; an erased pair is re-created by the next HIBP run. | 2 | 2 | Medium | Audited CLI `dsar-lookup` / `dsar-erase` using the blind index; keep an HMAC-only suppression list. See DPIA §6. | Backend lead, DPO | Open |
| TM-16 | `users` rows are never anonymized after deactivation (DATA_MODEL says 90 days). | 2 | 1 | Low | Add a `users_inactive` retention class to `purge_expired`. | Backend lead | Open |
| TM-17 | URL IOCs keep path and query verbatim; phishing URLs often embed a victim's address or token (third-party PD). | 2 | 2 | Medium | Mask email-like and token-like query values at canonicalization (keep a hash for matching), or drop the query for `phishing` threat types. | Backend lead (intel), DPO | Open |
| TM-18 | Log message text and tracebacks are not scrubbed. | 1 | 2 | Low | Apply `sanitize_error`-style scrubbing to `msg` and `exc` in `JsonFormatter`. | Backend lead | Open |
| TM-19 | Supply chain: scanners and SBOM not yet in CI; no image signing, provenance or admission policy in the design. | 2 | 3 | High | Deliver the CI chain; add cosign signing, SLSA provenance and an admission policy that only admits signed images. | Platform lead | Planned (feat/deploy) + design gap |
| TM-20 | Browser-side controls (CSP, escaping, no tokens) not yet verifiable. | 2 | 3 | High | Deliver feat/web; DAST and pentest against the built UI. | Frontend lead | Planned (feat/web) |
| TM-21 | Network controls not yet in place (egress proxy, NetworkPolicies, in-cluster TLS). Syslog (TCP/UDP) and SMTP cannot go through an HTTP proxy and need explicit egress rules. | 2 | 2 | Medium | Deliver deploy manifests; document per-destination egress rules for syslog and SMTP. | Platform lead | Planned (feat/deploy) |
| TM-22 | Blind-index key comes from an env setting, has no rotation path; with the key and a DB dump, guessed addresses can be confirmed. | 1 | 2 | Low | Load it from Vault KV; document rotation (decrypt, recompute HMACs, swap key). | Backend lead | Open |
| TM-23 | No Transit `rewrap` job after key rotation. | 1 | 1 | Low | Add a maintenance task that rewraps `secret_ciphertext` and `email_ciphertext`. | Backend lead | Designed, open |
| TM-24 | No cap on concurrent SSE streams per session. | 1 | 1 | Low | Limit to a few streams per session in Redis. | Backend lead (alerting) | Open |
| TM-25 | RFC 9207 `iss` response parameter not checked; ID token stored in the session for logout. | 1 | 1 | Low | Check `iss` when the IdP advertises `authorization_response_iss_parameter_supported`; accept as is otherwise. | Backend lead | Accepted |
| TM-26 | After a closed exposure is purged (365 days), the next HIBP run re-creates it as `new` and alerts again. | 3 | 1 | Medium | Keep an HMAC + breach tombstone (no email) for the HIBP lifetime of the breach; skip tombstoned pairs. | Backend lead (exposure) | Open |
| TM-27 | `lia_ref` on manual checks is free text, so any string satisfies the DB constraint. | 2 | 1 | Low | Validate against a configured register of approved LIA references (`LIA-SENTINEL-001`, …). | Backend lead, DPO | Open |
| TM-28 | Module 8 publishing: an auto-published incident can carry a false claim, category or severity, and a sent post cannot be corrected or retracted through the platform; the lawyer's answers on naming, labels and the channel's status are pending (AC-20). | 2 | 3 | High | Keep publishing off (the default) until L3, L4, L5, L8, Q7.6 and Q7.7 are answered and RG-03a is done; decide and build a correction procedure (BACKLOG RG-14) before switching on. | Owner, DPO | Open (owner, legal) |
| TM-29 | Prompt injection in collected or OCR text steers the local model within its schema: category, severity, sectors, claim flag, relevance of borderline items (AC-14). | 2 | 2 | Medium | Keep the LLM off until the owner accepts this risk; consider bounding the model's severity change against the rules result and sending model-confirmed borderline items to review when publishing is on. | Backend lead (regional) | Open |
| TM-30 | The dedicated Telegram account or the bot is restricted or banned by Telegram (AC-19). | 2 | 1 | Low | Web preview by default, read-only allowlist, low volume; organisation SIM; lawyer question L7 (RG-10). | Owner | Accepted (owner, 2026-12-02) |
| TM-31 | Onion isolation not yet observed live: Tor bootstrapping without DNS, CNI enforcement of the policies, Docker 26+ on the host; the tor image follows Debian's 0.4.9.15, behind upstream (AC-18). | 1 | 2 | Low | `make darkweb-check` and "Bootstrapped 100%" on the first start (RG-06a); rebuild the tor image regularly (RG-06c). | Owner, platform lead | Open (owner) |
| TM-32 | MTProto traffic cannot pass the egress proxy: Compose has no egress enforcement, and the Kubernetes `telegram-reader` with a Telegram-ranges policy is not built (ARCHITECTURE §4.5). | 2 | 1 | Low | BACKLOG RG-12. | Platform lead | Open |
| TM-33 | A stolen MTProto session or bot token gives full control of the dedicated account or the channel outside the platform; neither expires on its own (AC-17). | 1 | 3 | Medium | Dedicated account with a 2FA password on an organisation SIM; on suspicion log out, end the session in Telegram and revoke the bot token; Vault audit review. | Owner, platform lead | Open (owner) |

---

## 8. OWASP ASVS 4.0.3 Level 2 mapping

Status per chapter and section. "Implemented" means code and tests on `main`; it is not a formal ASVS verification (planned in Phase 6).

| Chapter | Section(s) | Status | Evidence / notes |
|---|---|---|---|
| **V1 Architecture, design and threat modeling** | 1.1 SDLC, threat model | Partial | This document; ARCHITECTURE §4; TDD rule in BRIEF. Missing: a scheduled threat-model review in CI or release gates. |
| | 1.4 Access-control architecture | Implemented | Single enforcement point `require()` (`app/security/deps.py`), route walk test (`tests/integration/test_route_permissions.py`). |
| | 1.5–1.9 I/O, crypto, logging, data-protection, communication architecture | Partial | Documented in ARCHITECTURE §4; in-cluster TLS planned (feat/deploy). |
| | 1.14 Configuration architecture | Partial | Production refusal of insecure config (`app/config.py`); segregation planned (feat/deploy). |
| **V2 Authentication** | 2.1–2.9 Passwords, authenticators, OTP, crypto verifiers | Delegated | The IdP authenticates; SentinelCTI stores no passwords. MFA enforced via `amr`/`acr` (`tests/integration/test_auth_flow.py::test_login_without_mfa_is_denied`). Keycloak OTP realm planned (feat/deploy). |
| | 2.2.1 Anti-automation | Implemented | Login bucket 10/min per IP (`tests/integration/test_http_security.py::test_login_has_its_own_stricter_bucket`); evasion issue TM-12. |
| | 2.10 Service authentication | Partial | Client-credentials JWT for machine clients; no static API keys. Role cap missing (TM-02). |
| **V3 Session management** | 3.1 Fundamentals | Implemented | Session id never in URLs; server-side store. |
| | 3.2 Session binding | Implemented | 256-bit random id, new at each login, stored hashed (`tests/integration/test_auth_flow.py::test_raw_session_ids_are_not_stored_in_redis`). |
| | 3.3 Termination | Partial | Logout invalidates (3.3.1); 30 min idle and 8 h absolute (3.3.2). Missing: list and terminate other sessions (3.3.4), revocation on deactivation (TM-03, TM-14). |
| | 3.4 Cookie-based sessions | Implemented | Secure, HttpOnly, SameSite=Lax, `__Host-` prefix, Path=/ (`app/api/auth.py`; production check `tests/unit/test_config.py::test_production_rejects_insecure_options`). |
| | 3.5 Token-based sessions | Implemented | Bearer JWT validated (signature, alg allowlist, `exp`, audience, registered client) (`tests/unit/test_oidc.py`). |
| | 3.6 Federated re-authentication | N/A / partial | Relies on the IdP session; no `max_age` request. |
| | 3.7 Defences against session exploits | Gap | No re-authentication before sensitive operations (TM-14). |
| **V4 Access control** | 4.1 General design | Implemented | Deny by default, least privilege, matrix in code (`app/security/rbac.py`; `tests/unit/test_rbac.py`). |
| | 4.2 Operation level (IDOR, CSRF) | Implemented | Single tenant, permission per route, sensitive-breach restriction; CSRF token + Origin (`tests/integration/test_http_security.py::test_unsafe_requests_need_a_valid_csrf_token`). |
| | 4.3 Other (admin MFA, browsing) | Implemented | MFA required for every interactive user; no directory listing (API only). |
| **V5 Validation, sanitization, encoding** | 5.1 Input validation | Implemented | Pydantic models, `extra="forbid"`, enums, limits; canonicalizers for IOCs and assets (`app/intel/canonical.py`, `tests/integration/test_assets_api.py::test_invalid_values_are_rejected`). |
| | 5.2 Sanitization and sandboxing | Implemented | `nh3` for HIBP HTML (`tests/unit/test_exposure_catalog.py`); SSRF guard (5.2.6) (`tests/unit/test_ssrf.py`); rule DSL without eval. |
| | 5.3 Output encoding and injection | Partial | SQL parameterized; CSV formula-safe; CEF escaped; mail header injection blocked. Browser output encoding planned (feat/web). |
| | 5.5 Deserialization | Implemented | JSON only (Celery `accept_content=["json"]`, `app/workers/celery_app.py`); no pickle or YAML loading in `app/`. |
| **V6 Stored cryptography** | 6.1 Data classification | Implemented | Class per table in DATA_MODEL.md; PD encrypted. |
| | 6.2 Algorithms | Implemented | AES-256-GCM with AAD, HKDF subkeys, HMAC-SHA256, SHA-256 (`app/core/crypto.py`; `tests/unit/test_crypto.py`). |
| | 6.3 Random values | Implemented | `secrets.token_urlsafe(32)` for session, CSRF, state, nonce; `os.urandom`-backed nonces. |
| | 6.4 Secret management | Partial | Vault Transit in production (enforced); Kubernetes auth supported (`app/core/vault.py`). Blind-index key not in Vault (TM-22); no rewrap job (TM-23). |
| **V7 Error handling and logging** | 7.1 Log content | Partial | No secrets in audit or log extras (`tests/integration/test_audit_log.py::test_sensitive_detail_keys_are_redacted`); message text not scrubbed (TM-18). |
| | 7.2 Log processing | Implemented | Login, denials, state changes, exports, downloads, PII views audited with request id, IP, user agent. |
| | 7.3 Log protection | Partial | Append-only hash chain and verification; external anchors open (TM-05). |
| | 7.4 Error handling | Implemented | Generic errors with request id (`tests/integration/test_http_security.py::test_unhandled_errors_are_generic`). |
| **V8 Data protection** | 8.1 General | Partial | `Cache-Control: no-store`; minimization; TLP enforcement gap (TM-08). |
| | 8.2 Client-side | Planned (feat/web) | No tokens or PII in browser storage by design. |
| | 8.3 Sensitive private data | Partial | Masking, encryption, `read_pii`, retention purge (`app/core/privacy.py::purge_expired`); reveal-on-demand and DSAR tooling missing (TM-04, TM-15). |
| **V9 Communication** | 9.1 Client TLS | Planned (feat/deploy) | HSTS emitted when `public_base_url` is https (`tests/integration/test_http_security.py::test_hsts_is_sent_for_https_deployments`); production requires https. |
| | 9.2 Server TLS | Partial | Outbound HTTPS with verification; syslog TLS verifies (`tests/integration/test_outputs_syslog.py::test_default_tls_context_requires_verification`); in-cluster TLS planned (feat/deploy). |
| **V10 Malicious code** | 10.1–10.3 | Partial | Lockfile; ruff `S` rules. SAST, dependency audit, image scan planned (feat/deploy); signing gap (TM-19). |
| **V11 Business logic** | 11.1 | Implemented | State machines, accepted-risk horizon ≤ 365 days, bulk reset ≤ 100 ids and admin-only, rate limits, dedup; alert-storm control missing (TM-07). |
| **V12 Files and resources** | 12.1–12.3 Upload | N/A | No file uploads. |
| | 12.4–12.5 Storage and download | Implemented | Paths confined to the storage root, `Content-Disposition: attachment`, audited download (`tests/integration/test_reports_api.py::test_download_is_an_audited_attachment`). |
| | 12.6 SSRF | Partial | Guard implemented; egress allowlist planned (feat/deploy); TM-10, TM-11. |
| **V13 API and web services** | 13.1 Generic | Implemented | Uniform envelope, auth on every route, JSON only. |
| | 13.2 RESTful | Partial | Methods and permissions per route; CSRF for cookie clients; schema validation; explicit `Content-Type` rejection not verified. |
| | 13.3–13.4 SOAP, GraphQL | N/A | |
| **V14 Configuration** | 14.1 Build and deploy | Planned (feat/deploy) | CI, reproducible images. |
| | 14.2 Dependencies | Partial | `uv.lock`; audits planned. |
| | 14.3 Unintended disclosure | Implemented | Docs/OpenAPI off in production; generic errors. |
| | 14.4 HTTP security headers | Implemented (API) / planned (feat/web) | `tests/integration/test_http_security.py::test_security_headers_are_set`. |
| | 14.5 Request header validation | Partial | Origin allowlist on unsafe methods; no CORS; `X-Forwarded-For` trusted only for `trusted_proxy_hops`. |

---

## 9. Security test plan

### 9.1 Existing automated tests (on `main`)
Run with the command in BRIEF.md. On f801c5f (2026-12-02) the full suite reports `1512 passed`. The security-relevant files are:

| Area | Test files |
|---|---|
| Authentication, sessions, OIDC | `tests/integration/test_auth_flow.py`, `tests/unit/test_oidc.py` |
| HTTP hardening, CSRF, rate limits, errors | `tests/integration/test_http_security.py` |
| Access control | `tests/integration/test_route_permissions.py`, `tests/unit/test_rbac.py`, permission cases in every `*_api.py` |
| Audit log | `tests/integration/test_audit_log.py`, `tests/integration/test_governance_api.py`, `tests/integration/test_workers.py` |
| Privacy and retention | `tests/integration/test_privacy.py`, `tests/integration/test_exposure_api.py`, `tests/integration/test_exposure_service.py`, `tests/integration/test_reports_generate.py` |
| Crypto and secrets | `tests/unit/test_crypto.py`, `tests/unit/test_vault.py`, `tests/unit/test_config.py`, `tests/integration/test_integrations_api.py`, `tests/integration/test_cli_secrets.py` |
| SSRF and outbound HTTP | `tests/unit/test_ssrf.py`, `tests/unit/test_outbound.py`, `tests/unit/test_outputs_channels.py`, `tests/integration/test_outputs_syslog.py`, `tests/integration/test_exposure_reset.py` |
| Injection and encoding | `tests/unit/test_outputs_cef.py`, `tests/unit/test_reports_render.py`, `tests/unit/test_exposure_catalog.py`, `tests/unit/test_outputs_messages.py`, `tests/unit/test_intel_canonical.py` |
| Rule DSL | `tests/unit/test_alerting_conditions.py`, `tests/unit/test_alerting_conditions_properties.py` (Hypothesis) |
| Resilience | `tests/integration/test_events.py`, `tests/integration/test_outputs_delivery.py`, `tests/integration/test_feeds_runner.py` |
| Module 8 (AC-13 to AC-20) | `tests/unit/test_regional_fetch.py`, `tests/unit/test_regional_connector_configs.py`, `tests/unit/test_regional_llm.py`, `tests/unit/test_regional_media.py`, `tests/unit/test_regional_telegram.py`, `tests/unit/test_outputs_telegram.py`, `tests/unit/test_regional_publish_policy.py`, `tests/unit/test_regional_publish_render.py`, `tests/unit/test_regional_darkweb.py`, `tests/unit/test_deploy_darkweb.py`, `tests/unit/test_regional_imports.py`, `tests/integration/test_regional_*.py` |

### 9.2 Tests to add (one per open risk)
| Risk | Test |
|---|---|
| TM-02 | A registered client whose token carries `sentinel-admin` gets only `service_reader`. |
| TM-03 | Deactivating a user ends its sessions; the next request is 401. |
| TM-04 | List responses are masked for everyone; reveal endpoint audits with a reason; cap enforced. |
| TM-07 | 10 000 matching events produce one storm alert and a bounded number of notifications. |
| TM-08 | `service_reader` export omits TLP:RED values. |
| TM-09 | An email channel with an external recipient is rejected. |
| TM-12 | Random cookies do not reset the per-IP budget. |
| TM-15/26 | DSAR erase removes the rows and a later HIBP run does not re-create them. |
| TM-18 | A logged exception containing `?token=...` is scrubbed. |
| TM-28 | A correction for a sent post is planned through the review queue, audited, and sent as a reply to the post. |
| TM-29 | An injected "critical" in a medium item never raises its incident past the agreed bound without review. |
| Contract (Module 6) | No route accepts an email, phone number or handle as a path or query parameter (route walk on parameter names). |

### 9.3 Planned assurance activities
| Activity | Tooling | Gate | Owner | Status |
|---|---|---|---|---|
| SAST | ruff `S` (today), Bandit, Semgrep (OWASP + Python + TypeScript rules) | CI, block on high | Platform lead | Planned (feat/deploy) |
| Dependency scanning | pip-audit, npm audit | CI, block on known-exploited or critical | Platform lead | Planned (feat/deploy) |
| Container and IaC scanning | Trivy (image + config), kubeconform | CI | Platform lead | Planned (feat/deploy) |
| SBOM | CycloneDX for backend and frontend images | Each release | Platform lead | Planned (feat/deploy) |
| DAST | OWASP ZAP baseline + authenticated API scan against the compose stack | Nightly | Security architect | Planned |
| Penetration test | External test focused on AC-01 to AC-20 (Module 8: AC-13 to AC-20) and ASVS L2 | Before production go-live (MVP-01) and yearly | Security architect | Planned |
| Module 8 live checks | `make darkweb-check` and the tor bootstrap (RG-06a), the bot smoke `make regional-smoke CONFIRM=yes` (RG-03b), one `telegram_web` run (RG-13), image analysis on real images (RG-05b) | Each with the owner's consent, before the feature is switched on | Owner | Planned |
| ASVS L2 verification | Walk-through of §8 with evidence | MVP-01, Phase 6 | Security architect | Planned |
| Audit-chain drill | Tamper a copy of the DB; confirm `/audit/verify` and the external anchor catch it | Quarterly | Platform lead | Planned |

---

## 10. Open items
1. Confirm with the HIBP subscription owner which domains are verified there; reconcile with `assets` (TM-01).
2. Decide the TLP policy for machine consumers and email recipients (TM-08, TM-09).
3. Agree the SIEM destination and Object Lock bucket for audit anchors (TM-05, feat/deploy).
4. Re-run this model when feat/web and feat/deploy merge, and before Modules 3–6 start; update §5.1, §5.7 and §8.
5. Track TM-01, TM-04, TM-19 and TM-20 (High) to closure before production go-live.
6. Review cadence: at every new module, every new external integration, and at least every six months.
7. Module 8: the lawyer's answers (LEGAL_QUESTIONS.md; DPIA §8.2.11) gate publishing (L3, L4, L5, L8, Q7.6, Q7.7), Telegram content in the LLM (L7) and onion reading (L6, L11). The owner's live checks (RG-03b, RG-05b, RG-06a, RG-13) close the "not observed" parts of AC-15, AC-18, AC-19 and AC-20. Track TM-28 (High) to closure before publishing is switched on.
