# SentinelCTI: the code, step by step

This guide walks through SentinelCTI in the order it was built, as recorded by
`git log --reverse --first-parent main`. Each step says what was added, how it works, which tests prove it and
how to try it. Baseline: `main` at `56cd553`. Paths are relative to the repository root unless a section says
otherwise; inside `backend/` code, `app/...` means `backend/app/...`.

New steps are appended to this file as further work streams merge (see [Coming next](#coming-next)).

## Contents

- [What SentinelCTI is](#what-sentinelcti-is)
- [Guardrails](#guardrails)
- [Backend package tree](#backend-package-tree)
- [Setup and running](#setup-and-running)
  - [Prerequisites](#prerequisites)
  - [Install, test, lint](#install-test-lint)
  - [Settings](#settings)
  - [Database and seeds](#database-and-seeds)
  - [Run the API, worker and beat](#run-the-api-worker-and-beat)
  - [Load third-party API keys](#load-third-party-api-keys)
  - [Calling the API from a shell](#calling-the-api-from-a-shell)
- [Step 1: Design documents](#step-1-design-documents)
- [Step 2: Backend foundation](#step-2-backend-foundation)
- [Step 3: Platform runtime](#step-3-platform-runtime)
- [Step 4: CLI load-secrets](#step-4-cli-load-secrets)
- [Step 5: Vulnerabilities module](#step-5-vulnerabilities-module)
- [Step 6: IOC intelligence module](#step-6-ioc-intelligence-module)
- [Step 7: Alerting module](#step-7-alerting-module)
- [Step 8: Breach exposure (Module 2)](#step-8-breach-exposure-module-2)
- [Step 9: Outputs: notifications and reports](#step-9-outputs-notifications-and-reports)
- [Step 10: Security and privacy documents](#step-10-security-and-privacy-documents)
- [Step 11: Web frontend](#step-11-web-frontend)
- [Coming next](#coming-next)
- [Appendix A: Domain events](#appendix-a-domain-events)
- [Appendix B: Celery tasks and beat schedule](#appendix-b-celery-tasks-and-beat-schedule)
- [Appendix C: Roles and permissions](#appendix-c-roles-and-permissions)

## What SentinelCTI is

SentinelCTI is a cyber threat intelligence and security-monitoring platform for a SOC that defends its own
organization and its own customers. It pulls threat feeds (NVD, CISA KEV, abuse.ch, OTX, MISP), matches CVEs and
IOCs against the organization's verified asset inventory, watches HIBP for breached employee accounts on the
organization's own domains, turns all of that into scored, deduplicated alerts, and pushes them to Slack, e-mail,
webhooks and SIEMs. A FastAPI backend (Postgres, Redis, Celery, optional OpenSearch) serves a Next.js dashboard.

## Guardrails

These come from the product brief and override every other consideration:

- "Monitor only the organization's own assets, domains, brands, and employee/customer accounts that have consented
  or are covered by policy."
- "No tooling that aggregates or profiles arbitrary private individuals by phone number, email, or Telegram handle."
- "GDPR-style data minimization, retention limits, and a lawful-basis field on every check performed."
- "Secrets in Vault or a cloud secrets manager; API keys encrypted at rest."
- "Rate limiting, input validation, OWASP ASVS L2 baseline."

How the code enforces them, in one line each:

| Guardrail | Enforcement in code |
|---|---|
| Own assets only | `assets.verified_at` plus DB CHECKs such as `hibp_requires_verified_domain`; `_check_monitoring()` in `backend/app/api/v1/assets.py`; `is_monitorable()` in `backend/app/exposure/service.py` |
| No profiling | No endpoint takes an e-mail, phone number or handle as a lookup key; HIBP is queried by verified domain only |
| Lawful basis | `open_record()` / `close_record()` in `backend/app/core/privacy.py`; DB CHECKs `lia_required` and `consent_ref_required` |
| Minimization and retention | `retention_policies` table and `purge_expired()`; e-mails encrypted with a blind index and stored masked for display |
| Secrets | `backend/app/core/crypto.py` (AES-GCM locally or Vault Transit); integration and channel secrets are write-only |
| ASVS L2 | `backend/app/security/` (OIDC + PKCE, server-side sessions, CSRF, RBAC, rate limits, security headers), pydantic bodies with `extra="forbid"` |

## Backend package tree

```text
backend/
├── alembic.ini, migrations/   Alembic baseline (schema, audit triggers, app-role grants)
├── pyproject.toml, uv.lock    Python 3.12 project managed with uv
├── tests/                     unit/, integration/, fixtures/<module>/, helpers/ (factories, OIDC stub)
└── app/
    ├── main.py                FastAPI factory create_app(): error handlers, routers, middleware
    ├── config.py              Settings: every field is an env var SENTINEL_<NAME>
    ├── db.py                  async SQLAlchemy engine and sessions
    ├── cli.py                 python -m app.cli seed | verify-audit | purge | dispatch | load-secrets
    ├── logging_config.py      JSON logs with request ids and secret scrubbing
    ├── models/                ORM tables for every module, raw DDL (audit chain), foundation seeds
    ├── schemas/               pydantic schemas of the foundation APIs
    ├── security/              OIDC client, Redis sessions, RBAC matrix, auth dependencies, ASGI middleware
    ├── core/                  audit, crypto/vault, events (outbox), privacy, risk, SSRF, outbound HTTP, mailer, ...
    ├── api/                   auth (BFF), health, errors, pagination; v1/ holds one router per resource
    ├── workers/               Celery app, async runtime, platform tasks (outbox dispatch, purge, audit anchor)
    ├── feeds/                 connector contract, feed runner, scheduling, feed source seeds
    ├── vulns/                 NVD + CISA KEV connectors, vulnerability sink, CVE-to-asset matching, ATT&CK sync
    ├── intel/                 IOC canonicalization, scoring, STIX, indicator sink, abuse.ch/OTX/MISP, OpenSearch
    ├── alerting/              rule DSL, alert engine, lifecycle, dashboard, SSE stream, notification fan-out
    ├── exposure/              HIBP client, exposure ingest, state machine, password-reset providers
    ├── outputs/               notification channels (Slack, e-mail, webhook, syslog CEF, Splunk HEC), delivery
    └── reports/               report generators, CSV/PDF rendering, cron schedules, file storage
```

Modules plug in by convention (`backend/app/core/discovery.py`): any package under `app/` may provide `tasks.py`
(Celery tasks and an optional `BEAT_SCHEDULE`), `handlers.py` (outbox handlers registered with `@on(...)`),
`seeds.py` (`async def apply(conn)`) and `connectors.py` (feed connectors and sinks). Every module in
`app/api/v1/` that exposes `router` is mounted under `/api/v1`. No shared registry has to be edited.

## Setup and running

### Prerequisites

- Python 3.12 and [uv](https://docs.astral.sh/uv/).
- PostgreSQL 16 (the `pg_trgm` extension is created by the migration). The test suite uses a server on
  `127.0.0.1:55432` (user and password `sentinel`); override it with `SENTINEL_TEST_PG_URL`.
- Redis 7 to run the API and workers (sessions, rate limits, Celery broker, SSE pub/sub). Tests use fakeredis.
- An OIDC identity provider (Keycloak in development) for browser logins. The deploy step will ship a dev realm;
  until it merges, bring your own (client `sentinel-web`, realm roles `sentinel-admin`, `sentinel-analyst`,
  `sentinel-viewer`, `sentinel-service-reader`).
- Optional: OpenSearch 2.x (IOC search index), HashiCorp Vault or OpenBao (Transit), an SMTP server.
- Node.js 20.9 or newer for the frontend ([Step 11](#step-11-web-frontend)).
- `curl` and `jq` for the examples below.

### Install, test, lint

```bash
cd backend
unset PYTHONPATH                       # a foreign PYTHONPATH breaks the 3.12 venv
export PATH="$HOME/.local/bin:$PATH"
uv sync                                # runtime + dev dependency groups
uv run pytest tests -q -p no:cacheprovider          # full suite, about 100 s
uv run pytest tests/unit/test_rbac.py -q            # one file while iterating
uv run ruff format app tests && uv run ruff check app tests
```

On `main` at `56cd553` the full suite reports **1,512 passed**. `tests/conftest.py` creates a fresh, randomly named
database per pytest session (`Base.metadata.create_all` plus `apply_seeds`) and wipes data after every test that
uses `db`, `session` or `client`. Useful fixtures: `session`, `sessionmaker`, `client` (anonymous),
`make_client(role)` (a logged-in client with CSRF and Origin headers set), `fake_redis`, `settings_env(**overrides)`.
Factories live in `tests/helpers/factories.py` (`make_asset`, `make_ioc`, `make_processing_record`, `make_alert`,
`make_breach`, `make_exposure`, `make_report`) and in `tests/helpers/<module>_factories.py`. HTTP is mocked with
`respx`; no test reaches the network.

### Settings

`backend/app/config.py` defines one `Settings` class (`env_prefix="SENTINEL_"`, also read from `.env`). Lists and
dicts are JSON, for example `SENTINEL_OIDC_SERVICE_CLIENTS='["siem-connector"]'`. Placeholders in angle brackets
are values you supply; never commit them.

| Variable(s) | Default | Notes |
|---|---|---|
| `SENTINEL_ENVIRONMENT` | `development` | `development`, `test` or `production` |
| `SENTINEL_PUBLIC_BASE_URL` | `http://localhost:8088` | Origin the browser uses; the OIDC callback is `<base>/api/auth/callback` |
| `SENTINEL_LOG_LEVEL`, `SENTINEL_LOG_JSON` | `INFO`, `true` | |
| `SENTINEL_DATABASE_URL` | `postgresql+asyncpg://sentinel_app:<password>@localhost:5432/sentinel` | The app connects as the restricted role |
| `SENTINEL_DATABASE_POOL_SIZE`, `SENTINEL_DATABASE_ECHO` | `10`, `false` | |
| `SENTINEL_REDIS_URL` | `redis://localhost:6379/0` | Sessions, rate limits, pub/sub |
| `SENTINEL_CELERY_BROKER_URL` | unset | Falls back to the Redis URL |
| `SENTINEL_OPENSEARCH_URL` | unset | Unset disables the IOC index (Postgres stays the source of truth) |
| `SENTINEL_OPENSEARCH_INDEX`, `_USERNAME`, `_PASSWORD`, `_VERIFY_TLS` | `sentinel-iocs`, unset, unset, `true` | The index setting is an alias |
| `SENTINEL_OIDC_ISSUER` | `http://localhost:8080/realms/sentinel` | |
| `SENTINEL_OIDC_DISCOVERY_URL`, `SENTINEL_OIDC_BACKCHANNEL_BASE_URL` | unset | Discovery defaults to `<issuer>/.well-known/openid-configuration` |
| `SENTINEL_OIDC_CLIENT_ID`, `SENTINEL_OIDC_CLIENT_SECRET` | `sentinel-web`, empty | Secret: `<oidc client secret>`; required in production |
| `SENTINEL_OIDC_SCOPES`, `SENTINEL_OIDC_AUDIENCE` | `openid profile email`, unset | |
| `SENTINEL_OIDC_SERVICE_CLIENTS` | `[]` | Client ids allowed to call the API with bearer tokens |
| `SENTINEL_OIDC_ROLE_CLAIM`, `SENTINEL_OIDC_ROLE_MAP` | `realm_access.roles`, `{"sentinel-admin": "admin", ...}` | IdP role to platform role |
| `SENTINEL_OIDC_ALLOWED_ALGS`, `SENTINEL_OIDC_ACR_VALUES_REQUEST` | `["RS256","PS256","ES256"]`, unset | |
| `SENTINEL_MFA_REQUIRED`, `SENTINEL_MFA_AMR_VALUES`, `SENTINEL_MFA_ACR_VALUES` | `true`, `["mfa","otp","totp","hwk","swk","webauthn"]`, `[]` | Login is refused without a matching `amr`/`acr` |
| `SENTINEL_SESSION_COOKIE_NAME`, `SENTINEL_SESSION_COOKIE_SECURE` | `__Host-sentinel_session`, `true` | |
| `SENTINEL_SESSION_IDLE_TIMEOUT_SECONDS`, `SENTINEL_SESSION_ABSOLUTE_TIMEOUT_SECONDS` | `1800`, `28800` | |
| `SENTINEL_ALLOWED_ORIGINS`, `SENTINEL_TRUSTED_PROXY_HOPS` | `[]` (means the public base URL), `0` | Origin check for unsafe methods; client IP from `X-Forwarded-For` |
| `SENTINEL_CRYPTO_PROVIDER` | `local` | `local` (AES-GCM) or `vault` (Transit); production requires `vault` |
| `SENTINEL_LOCAL_MASTER_KEY` | unset | `<base64 of 32 random bytes>`; required when the provider is `local` |
| `SENTINEL_BLIND_INDEX_KEY` | unset | `<base64 of 32 random bytes>`; HMAC key for e-mail blind indexes; required in production |
| `SENTINEL_VAULT_ADDR`, `_TOKEN`, `_K8S_ROLE`, `_K8S_JWT_PATH` | unset, unset, unset, service-account token path | Token or Kubernetes auth |
| `SENTINEL_VAULT_TRANSIT_MOUNT`, `_INTEGRATIONS_KEY`, `_PII_KEY` | `transit`, `sentinel-integrations`, `sentinel-pii` | |
| `SENTINEL_RATE_LIMIT_ENABLED` | `true` | |
| `SENTINEL_RATE_LIMIT_READ_PER_MINUTE`, `_WRITE_`, `_LOGIN_`, `_EXPORT_` | `300`, `60`, `10`, `5` | Per subject and bucket; 429 with `Retry-After` |
| `SENTINEL_MAX_BODY_BYTES` | `1048576` | |
| `SENTINEL_HTTP_TIMEOUT_SECONDS`, `SENTINEL_HTTP_MAX_RESPONSE_BYTES` | `30.0`, `67108864` | Outbound HTTP limits |
| `SENTINEL_OUTBOUND_PROXY_URL`, `SENTINEL_OUTBOUND_ALLOW_PRIVATE_HOSTS` | unset, `[]` | Egress proxy; SSRF guard exceptions |
| `SENTINEL_USER_AGENT` | `SentinelCTI/0.1 (security-operations)` | |
| `SENTINEL_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD` | unset, `587`, unset, unset | Password: `<smtp password>` |
| `SENTINEL_SMTP_STARTTLS`, `SENTINEL_SMTP_TLS`, `SENTINEL_SMTP_FROM` | `true`, `false`, `sentinel@localhost` | |
| `SENTINEL_REPORT_STORAGE_DIR` | `/data/reports` | Reports and daily audit anchors |
| `SENTINEL_DEFAULT_LIA_REF` | `LIA-SENTINEL-001` | Reference written on system checks |

With `SENTINEL_ENVIRONMENT=production` the model refuses to load unless the provider is `vault`, the cookie is
`Secure` and `__Host-` prefixed, the base URL is `https`, MFA is required, the OIDC client secret is set and a
blind-index key is configured (`Settings._production_problems`).

Variables read outside `Settings`: `SENTINEL_MIGRATIONS_DATABASE_URL` (Alembic, `backend/migrations/env.py`),
`SENTINEL_TEST_PG_URL` (tests), and the `load-secrets` inputs `NVD_API_KEY`, `ABUSECH_AUTH_KEY`, `OTX_API_KEY`,
`HIBP_API_KEY`, `MISP_API_KEY`, `MISP_BASE_URL`.

A minimal local-development environment (plain HTTP, so the cookie is not `__Host-`):

```bash
export SENTINEL_ENVIRONMENT=development
export SENTINEL_PUBLIC_BASE_URL=http://localhost:3100          # the Next.js dev server proxies /api
export SENTINEL_SESSION_COOKIE_NAME=sentinel_session
export SENTINEL_SESSION_COOKIE_SECURE=false
export SENTINEL_LOCAL_MASTER_KEY="$(python3 -c 'import base64,os;print(base64.b64encode(os.urandom(32)).decode())')"
export SENTINEL_BLIND_INDEX_KEY="$(python3 -c 'import base64,os;print(base64.b64encode(os.urandom(32)).decode())')"
export SENTINEL_DATABASE_URL='postgresql+asyncpg://sentinel_app:<password>@localhost:5432/sentinel'
export SENTINEL_REDIS_URL=redis://localhost:6379/0
export SENTINEL_OIDC_ISSUER=http://localhost:8080/realms/sentinel
export SENTINEL_OIDC_CLIENT_SECRET='<oidc client secret>'
```

Keep the two keys stable: data encrypted under one master key cannot be read with another.

### Database and seeds

```bash
cd backend
SENTINEL_MIGRATIONS_DATABASE_URL='postgresql+asyncpg://<owner>:<password>@localhost:5432/sentinel' \
  uv run alembic upgrade head          # schema, pg_trgm, audit triggers, chain head, grants
uv run python -m app.cli seed          # retention defaults, feed sources, default alert rules
```

Migrations run as the schema owner. The single baseline (`migrations/versions/20261125_0001_initial_schema.py`)
grants the application role `SELECT, INSERT, UPDATE, DELETE` on all tables, then revokes `UPDATE, DELETE, TRUNCATE`
on `audit_log` and all writes on `audit_chain_head`. The role name comes from the Postgres setting
`sentinel.app_role` (default `sentinel_app`). The ORM models have not changed since the baseline, so it covers
every module.

### Run the API, worker and beat

```bash
cd backend
uv run uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000
uv run celery -A app.workers.celery_app worker -Q default,feeds,alerts,notify,reports,maintenance
uv run celery -A app.workers.celery_app beat          # exactly one beat process
```

`GET /api/health/live` returns `{"status": "ok"}`; `GET /api/health/ready` checks Postgres and Redis and returns
503 when either is down. In development the OpenAPI UI is at `/api/docs` (disabled in production). Beat drives
everything periodic, including the outbox dispatcher every 5 seconds; without a worker and beat, events stay in
`event_outbox` and no alerts are created. `uv run python -m app.cli dispatch` drains the outbox once by hand.

The other operational commands: `uv run python -m app.cli verify-audit` (exit 1 if the hash chain is broken) and
`uv run python -m app.cli purge` (retention purge now).

### Load third-party API keys

```bash
cd backend
uv run python -m app.cli load-secrets                    # from the environment
uv run python -m app.cli load-secrets --env-file ../.env # and from a .env file
# prints e.g. {"abusech": "skipped", "hibp": "set", "misp": "skipped", "nvd": "unchanged", "otx": "skipped"}
```

Details in [Step 4](#step-4-cli-load-secrets). Admins can also set keys with `PUT /api/v1/integrations/{name}`.

### Calling the API from a shell

Browser sessions use an HttpOnly cookie. Unsafe methods also need `X-CSRF-Token` (from `GET /api/auth/me`) and
an allowed `Origin`. To try endpoints with curl, log in once in a browser at
`http://localhost:3100/api/auth/login?return_to=/` (the Next.js dev server from Step 11, or point
`SENTINEL_PUBLIC_BASE_URL` at the API directly), copy the `sentinel_session` cookie value, then:

```bash
export API=http://localhost:8000 ORIGIN=http://localhost:3100
export SID='<sentinel_session cookie value>'
export CSRF=$(curl -s -H "Cookie: sentinel_session=$SID" "$API/api/auth/me" | jq -r .csrf_token)
sc() { curl -s -H "Cookie: sentinel_session=$SID" -H "X-CSRF-Token: $CSRF" -H "Origin: $ORIGIN" \
            -H 'Content-Type: application/json' "$@"; }
sc "$API/api/auth/me" | jq '{roles, permissions}'
```

Every "Try it" below uses `sc`. Without an IdP, run the step's tests instead, or use the mock API from Step 11,
which serves the same paths.

---

## Step 1: Design documents

Commit `572626e`.

**Goal.** Fix the scope, architecture, data model and MVP backlog before any code, so the parallel work streams
share one contract.

**Files**

| Path | Purpose |
|---|---|
| `README.md` | Project summary, document index, guardrails, target repository layout |
| `docs/ARCHITECTURE.md` | Components, key flows (feeds, exposure, alerting, reports, analyst access), security architecture, scoring models, deployment, decisions |
| `docs/architecture.html` | Architecture diagram (open in a browser) |
| `docs/DATA_MODEL.md` | ERD, every table with constraints, data classification (I, P, PD, SPD, S) and retention |
| `docs/BACKLOG.md` | Phased backlog (Phase 0 foundation to Phase 6) with acceptance criteria and MVP exit criteria |
| `.gitignore` | Ignore rules |

**How it works**

- `ARCHITECTURE.md` §1 maps each guardrail to an enforcement point; §2 lists the components (ingress, Next.js web,
  FastAPI API, Celery workers and beat, Redis, Postgres, OpenSearch, report store, IdP, Vault, egress proxy).
- §3 describes the flows the later steps implement: feed ingestion (M1), breach exposure (M2), alerting (M7),
  reports, analyst access.
- §4 fixes the security design: RBAC matrix, hash-chained audit log, envelope encryption, ASVS L2 baseline.
- §5 defines the scoring used in code: IOC confidence (noisy-OR with decay), TTL per type, alert risk and severity,
  ATT&CK tagging.
- `DATA_MODEL.md` defines every table that `backend/app/models/` creates in Step 2, including the lawful-basis
  `processing_records` table and the insert-only `audit_log`.
- Module numbers used throughout: 1 threat feeds, 2 breach exposure, 7 alerting and reporting; 3 to 6 are later
  phases.

**Key code.** The alert risk formula, `docs/ARCHITECTURE.md` §5.3, implemented later in `backend/app/core/risk.py`:

```text
base         = 10 × CVSS base score        # v4.0 → v3.1 → v3.0; unknown → 5.0
asset_factor = 0.6 + 0.1 × criticality     # 1 → 0.7 … 5 → 1.1; no asset → 0.9
bonus        = +15 if in CISA KEV, +5 if known ransomware use
risk         = clamp(round(base × asset_factor + bonus), 0, 100)
severity     = critical ≥ 90 · high ≥ 70 · medium ≥ 40 · low ≥ 15 · info
```

**Tests.** None (documents only). Later steps test the formulas, for example `backend/tests/unit/test_risk.py`.

**Try it.** Open `docs/architecture.html` in a browser; read `docs/ARCHITECTURE.md` §3 next to the step that
implements each flow.

---

## Step 2: Backend foundation

Commit `8d31785`.

**Goal.** Everything the modules build on: configuration, encryption, browser and machine authentication, RBAC,
the tamper-evident audit trail, lawful-basis records and retention, the transactional outbox, all ORM tables, and
the asset, integration, audit, privacy and user APIs.

**Files** (under `backend/`)

| Path | Purpose |
|---|---|
| `pyproject.toml`, `uv.lock`, `pyrightconfig.json` | Dependencies (FastAPI, SQLAlchemy 2 async, pydantic v2, ...), pytest and ruff settings |
| `app/main.py` | `create_app()`: error handlers, health and auth routers, auto-mounted `/api/v1` routers, middleware |
| `app/config.py` | `Settings` and `get_settings()`; production safety checks |
| `app/db.py` | Async engine and session factory, `get_session` dependency |
| `app/logging_config.py` | Structured JSON logging with request correlation and secret scrubbing |
| `app/security/oidc.py` | OIDC relying party: discovery, PKCE, code exchange, token validation, `extract_roles`, `mfa_satisfied` |
| `app/security/sessions.py` | `SessionStore`: Redis sessions keyed by `sha256(sid)`, idle and absolute timeouts, per-session CSRF token |
| `app/security/rbac.py` | `Role`, the `PERMISSIONS` matrix, `Principal` |
| `app/security/deps.py` | `resolve_principal`, `require(perm)`, `authenticated()`, `public()`, CSRF and Origin checks |
| `app/security/middleware.py` | Pure ASGI middleware: request context, security headers, rate limits, body-size limit |
| `app/api/auth.py` | `/api/auth/login`, `/callback`, `/logout`, `/me` (backend-for-frontend) |
| `app/api/health.py` | `/api/health/live`, `/api/health/ready` |
| `app/api/errors.py` | `ApiError` and the `{"error": {...}}` envelope |
| `app/api/pagination.py` | `Page[T]`, opaque keyset cursors, `escape_like` |
| `app/api/v1/__init__.py` | `discover_routers()`: mounts every module with a `router` |
| `app/api/v1/assets.py` | Asset inventory, verification, software inventory; the route template for later modules |
| `app/api/v1/integrations.py` | Integration credentials with write-only, encrypted secrets |
| `app/api/v1/audit.py` | Audit log browsing and chain verification |
| `app/api/v1/privacy.py` | Processing records and retention policies |
| `app/api/v1/users.py` | Users for assignee pickers (provisioned just in time at login) |
| `app/core/crypto.py` | `LocalAesGcmProvider`, `VaultTransitProvider`, `encrypt_secret`, `encrypt_pii`, `BlindIndex`, `mask_email`, `secret_fingerprint` |
| `app/core/vault.py` | Minimal async Vault client (token or Kubernetes auth, Transit, KV v2) |
| `app/core/integrations.py` | `get_secret`, `set_secret`, `clear_secret`, `validate_config` |
| `app/core/audit.py` | `record()`, `record_independent()`, `verify_chain()`, request context, `redact()` |
| `app/core/privacy.py` | `ProcessingBasis`, `system_basis()`, `open_record()`, `close_record()`, `purge_expired()` |
| `app/core/events.py` | `emit()`, `dispatch_pending()`, `on()`, `publish_realtime()` (Redis channel `sentinel:events`) |
| `app/core/risk.py` | `score_vulnerability`, `score_ioc_match`, `score_exposure`, `score_system_event`, `severity_for` |
| `app/core/ssrf.py` | `validate_url`, `validate_host_port`: blocks non-public destinations for user-configured URLs |
| `app/core/canonical.py` | Canonical forms of asset values |
| `app/core/discovery.py` | `app_packages()`, `import_app_modules(suffix)` |
| `app/core/redis.py` | Process-wide async Redis client (tests inject fakeredis) |
| `app/models/base.py`, `app/models/ddl.py` | Declarative base and helpers; raw DDL for `pg_trgm` and the hash-chained audit log |
| `app/models/foundation.py` | Users, assets, software, integrations, processing records, retention, audit log, outbox |
| `app/models/intel.py`, `exposure.py`, `alerting.py` | Module 1, 2 and 7 tables, defined up front so modules never edit shared files |
| `app/models/seed.py` | `apply_seeds()`: audit chain head, retention defaults, then every `app/<pkg>/seeds.py` |
| `app/schemas/foundation.py` | Request and response models of the foundation APIs |
| `tests/conftest.py`, `tests/helpers/factories.py`, `tests/helpers/oidc.py` | Fixtures, factories, a stub IdP |
| `tests/unit/test_{config,crypto,oidc,rbac,risk,ssrf,vault}.py` | Unit tests |
| `tests/integration/test_{assets_api,audit_log,auth_flow,events,governance_api,http_security,integrations_api,privacy,route_permissions}.py` | Integration tests |

**How it works**

- *Login (BFF).* `GET /api/auth/login` stores a single-use state (nonce, PKCE verifier, return path) in Redis and
  redirects to the IdP. `/callback` exchanges the code, validates the ID token, requires MFA (`amr`/`acr`), maps
  IdP roles through `oidc_role_map`, provisions the user just in time and sets the session cookie. Tokens never
  reach the browser.
- *Machine clients* send `Authorization: Bearer <token>`; `resolve_principal` validates it and builds a service
  `Principal`. `service_reader` has only `iocs:read`, `iocs:export` and `alerts:read`.
- *Authorization.* Every route depends on `require("<perm>")`, `authenticated()` or `public()`.
  `tests/integration/test_route_permissions.py` walks all routes and fails on any route without a decision. A
  denial is written to the audit log in its own transaction (`authz.denied`).
- *CSRF.* For cookie sessions, unsafe methods need `X-CSRF-Token` equal to the session's token and an `Origin` (or
  `Referer`) in `effective_allowed_origins`.
- *Audit.* Every state-changing endpoint calls `await audit.record(...)` in the same transaction. A `BEFORE INSERT`
  trigger assigns a gapless id and chains `hash = sha256(prev_hash || canonical row)`; other triggers reject
  `UPDATE`, `DELETE` and `TRUNCATE`. `redact()` strips secret-looking keys from `details`. `GET /api/v1/audit/verify`
  recomputes the chain.
- *Lawful basis.* Every check against an asset or identifier calls `open_record()` with a `ProcessingBasis`, and
  `close_record()` when done. `result_summary` accepts only counts, flags and short codes without `@`. The DB
  enforces `lia_required`, `consent_ref_required` and `performer_required`.
- *Retention.* `retention_policies` holds days per data class (seeded: e.g. `processing_records` 1095,
  `audit_log` 2555, `event_outbox` 30); `purge_expired()` deletes what is past due.
- *Events.* Producers call `emit(session, type, entity_type=..., entity_id=..., payload=...)` in the same
  transaction as their data change (transactional outbox). `dispatch_pending()` takes due rows with
  `FOR UPDATE SKIP LOCKED`, runs each matching handler in a SAVEPOINT, retries failures with backoff
  (5 s up to 2 h) and parks an event after 8 attempts. Delivery is at least once, so handlers are idempotent.
- *Guardrail on assets.* Monitoring flags require a verified asset of the right type, both in the API
  (`_check_monitoring`) and in DB CHECKs. `POST /assets/{id}/unverify` also turns monitoring off.
- *Secrets.* Integration secrets are encrypted with a context string (`secret_context(name)`), returned only as
  `has_secret` and `secret_fingerprint`, and never logged or audited.

**Key code**

`backend/app/security/deps.py`, `require()`: the dependency every route uses.

```python
def require(permission: str) -> Callable[[Request], Awaitable[Principal]]:
    if permission not in PERMISSIONS:
        raise ValueError(f"unknown permission {permission!r}")

    async def dependency(request: Request) -> Principal:
        principal = await resolve_principal(request)
        if principal is None:
            raise ApiError(401, "unauthenticated", "Authentication required")
        if not principal.has(permission):
            await audit.record_independent(
                action="authz.denied",
                outcome="denied",
                actor=principal,
                target_type="route",
                target_id=f"{request.method} {request.url.path}",
                details={"permission": permission},
            )
            raise ApiError(403, "forbidden", "You do not have permission to perform this action")
        return principal

    dependency.__sentinel_permission__ = permission  # type: ignore[attr-defined]
    dependency.__name__ = f"require_{permission.replace(':', '_')}"
    return dependency
```

`backend/app/core/privacy.py`, `ProcessingBasis` and `system_basis()`: the lawful basis attached to every check.

```python
class ProcessingBasis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lawful_basis: LawfulBasis
    purpose: str = Field(min_length=10, max_length=500)
    lia_ref: str | None = Field(default=None, max_length=100)
    consent_ref: str | None = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def _references(self) -> ProcessingBasis:
        if self.lawful_basis == "legitimate_interests" and not self.lia_ref:
            raise ValueError("lia_ref (Legitimate Interests Assessment reference) is required for legitimate_interests")
        if self.lawful_basis == "consent" and not self.consent_ref:
            raise ValueError("consent_ref is required when the lawful basis is consent")
        return self


def system_basis(check_type: str) -> ProcessingBasis:
    """Basis for scheduled checks: legitimate interests under the platform's documented LIA."""
    return ProcessingBasis(
        lawful_basis="legitimate_interests",
        purpose=SYSTEM_PURPOSES[check_type],
        lia_ref=get_settings().default_lia_ref,
    )
```

`backend/app/models/ddl.py`, `audit_log_chain()` (SQL inside a Python string): the hash chain.

```sql
CREATE OR REPLACE FUNCTION audit_log_chain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $fn$
DECLARE
  head audit_chain_head;
BEGIN
  SELECT * INTO head FROM audit_chain_head WHERE id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING MESSAGE = 'audit chain head row is missing';
  END IF;
  NEW.id := head.last_id + 1;
  NEW.ts := clock_timestamp();
  NEW.prev_hash := head.last_hash;
  NEW.hash := sha256(NEW.prev_hash || convert_to(audit_canonical(NEW), 'UTF8'));
  UPDATE audit_chain_head SET last_id = NEW.id, last_hash = NEW.hash WHERE id = 1;
  RETURN NEW;
END
$fn$
```

**Tests**

- `test_auth_flow.py`: PKCE, state and nonce, single-use state, safe `return_to`, MFA via `amr` or `acr`, role
  checks, logout with CSRF, idle and absolute session lifetimes, hashed session ids in Redis.
- `test_route_permissions.py`: every route declares `require(...)`, `authenticated()` or `public()`; only
  allowlisted routes are public; every permission used exists in the matrix.
- `test_audit_log.py`: gapless chain, append-only table, detection of modified, deleted and truncated rows,
  concurrent writers, redaction, `record_independent` surviving a caller rollback.
- `test_privacy.py`: lawful-basis validation, DB constraints, `result_summary` rules, retention purge, legal hold.
- `test_events.py`: transactional `emit`, handler isolation, retry with backoff then parking, concurrent
  dispatchers processing each event once.
- `test_http_security.py`: security headers and HSTS, body limit, rate limits (separate login bucket), CSRF,
  bearer-token scopes, the error envelope, audited 403s.
- `test_assets_api.py`, `test_integrations_api.py`, `test_governance_api.py`: the foundation endpoints.
- Unit: `test_crypto.py`, `test_vault.py`, `test_oidc.py`, `test_rbac.py`, `test_risk.py`, `test_ssrf.py`,
  `test_config.py`.

**Try it**

```bash
curl -s "$API/api/health/live"
# Create, verify and monitor an organization-owned domain (admin: assets:write)
ASSET=$(sc -X POST "$API/api/v1/assets" \
  -d '{"type":"domain","value":"example.com","criticality":4,"environment":"prod"}' | jq -r .id)
sc -X POST "$API/api/v1/assets/$ASSET/verify" -d '{"method":"dns_txt","evidence":"TXT record checked"}'
sc -X PATCH "$API/api/v1/assets/$ASSET" -d '{"monitor_hibp":true}' | jq '{verified, monitor_hibp}'
sc "$API/api/v1/audit?limit=5" | jq '.items[] | {action, outcome, hash}'   # audit:read
sc "$API/api/v1/audit/verify"                                              # audit:verify
sc "$API/api/v1/privacy/retention"                                         # privacy:read
```

Without a session: `cd backend && uv run pytest tests/integration/test_assets_api.py tests/integration/test_audit_log.py -q`.

---

## Step 3: Platform runtime

Commit `c12df44`, followed by the fix `f2facca` (beat schedule collection no longer depends on import order).

**Goal.** The runtime the modules share: outbound HTTP with limits, a mailer, Celery with queues and auto-collected
beat schedules, the Alembic baseline with app-role grants, the operational CLI, ATT&CK heuristics, the feed
connector contract and the REST/event contract (`docs/API.md`).

**Files**

| Path | Purpose |
|---|---|
| `backend/app/core/http.py` | `outbound_client()`, `fetch()`, `request_with_retries()` (size caps, retries, `Retry-After`), `redact_url()` |
| `backend/app/core/mailer.py` | `send_email()`: SMTP with header-injection and address checks |
| `backend/app/core/attack_map.py` | `suggest_for_event()`, `suggest_for_threat_types()`, `is_technique_id()` |
| `backend/app/feeds/base.py` | Connector contract: observations, `Batch`, `FeedContext`, `Connector`, sinks, `register_connector`, `register_sink`, `load_plugins()` |
| `backend/app/workers/celery_app.py` | `celery_app`, `QUEUES`, `TASK_ROUTES`, beat schedule merged from every `tasks.py` |
| `backend/app/workers/runtime.py` | `run_async()`: one persistent event loop per worker process |
| `backend/app/workers/tasks.py` | Platform tasks: outbox dispatch, retention purge, daily audit anchor |
| `backend/app/cli.py` | `seed`, `verify-audit`, `purge`, `dispatch` |
| `backend/alembic.ini`, `backend/migrations/env.py`, `backend/migrations/script.py.mako` | Alembic setup (async engine, owner URL) |
| `backend/migrations/versions/20261125_0001_initial_schema.py` | Baseline schema, audit DDL, chain head seed, `GRANTS_SQL` |
| `backend/app/alerting/notify.py` | Contract stub for `enqueue_for_alert` (implemented in Step 9) |
| `docs/API.md` | REST paths, shapes, permissions and domain-event payloads shared with the web UI |
| `backend/tests/integration/test_workers.py`, `backend/tests/unit/test_{attack_map,feeds_base,outbound}.py` | Tests |

**How it works**

- *Outbound HTTP.* Connectors and channels use `outbound_client()` with `fetch()` or `request_with_retries()`,
  which enforce `SENTINEL_HTTP_MAX_RESPONSE_BYTES`, retry transient errors and honor `Retry-After`. URLs that may
  carry keys are logged through `redact_url()`. Destinations that users configure (webhooks, SIEM, MISP, reset
  hooks) must also pass `app.core.ssrf.validate_url` or `validate_host_port` at save time and at send time;
  redirects are never followed.
- *Celery.* Task names are `sentinel.<area>.<action>`; the area picks the queue. Each module's `tasks.py` is
  imported automatically and its `BEAT_SCHEDULE` merged; `f2facca` re-collects the schedule after finalize so import
  order no longer matters. Tasks are thin sync wrappers around async functions run by `run_async()`; tests call the
  async functions directly. Request handlers enqueue through a small module-level function (for example
  `enqueue_pull`) that tests monkeypatch.
- *Audit anchor.* `write_audit_anchor()` verifies the chain daily and appends the head id and hash to
  `<report_storage_dir>/audit-anchors/<date>.jsonl`, so tampering by a database superuser is detectable outside
  the database.
- *Feed contract.* `beat/API -> runner -> Connector.fetch(ctx) yields Batch -> sinks persist -> commit`. Connectors
  never touch the database and drop reporter names, e-mails and free text. Sinks (`indicator`, `vulnerability`)
  persist inside the runner's transaction and emit domain events. The runner itself arrives in Step 5.
- *API contract.* `docs/API.md` lists every path with its permission, the error envelope, pagination and the
  domain events. Later modules implement against it and report any deviation.

**Key code**

`backend/app/workers/celery_app.py`, `TASK_ROUTES`:

```python
QUEUES = ("default", "feeds", "alerts", "notify", "reports", "maintenance")
TASK_ROUTES = {
    "sentinel.feeds.*": {"queue": "feeds"},
    "sentinel.exposure.*": {"queue": "feeds"},
    "sentinel.events.*": {"queue": "alerts"},
    "sentinel.alerts.*": {"queue": "alerts"},
    "sentinel.notify.*": {"queue": "notify"},
    "sentinel.reports.*": {"queue": "reports"},
    "sentinel.maintenance.*": {"queue": "maintenance"},
}
```

`backend/app/feeds/base.py`, `Connector`:

```python
class Connector(Protocol):
    key: ClassVar[str]  # a feed_sources.key (see app.models.intel.FEED_KEYS)

    def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        """Async generator yielding batches (keep each batch <= ~2000 observations)."""
        ...
```

`backend/app/workers/tasks.py`, the thin task wrappers:

```python
@celery_app.task(name="sentinel.events.dispatch", ignore_result=True)
def dispatch_events() -> int:
    return run_async(dispatch_all())


@celery_app.task(name="sentinel.maintenance.retention_purge", ignore_result=True)
def retention_purge() -> dict[str, int]:
    return run_async(purge_and_audit())


@celery_app.task(name="sentinel.maintenance.audit_anchor", ignore_result=True)
def audit_anchor() -> dict[str, Any]:
    return run_async(write_audit_anchor())
```

**Tests**

- `test_workers.py`: routes and merged beat schedules (independent of import order), one event loop per worker,
  outbox drain, retention job audit, audit anchor file.
- `test_outbound.py`: no redirects, declared and streamed size caps, retries with `Retry-After`; the mailer's
  header-injection and recipient checks.
- `test_feeds_base.py`: registration, `Batch` counters, `load_plugins()` tolerating packages without connectors.
- `test_attack_map.py`: heuristic technique suggestions.

**Try it**

```bash
cd backend
uv run python -m app.cli verify-audit      # prints the verification result; exit 1 if broken
uv run python -m app.cli dispatch          # drain the outbox once
uv run celery -A app.workers.celery_app inspect registered   # with a worker running
uv run pytest tests/integration/test_workers.py tests/unit/test_outbound.py -q
```

---

## Step 4: CLI load-secrets

Commit `ef02d97`.

**Goal.** Let operators store third-party API keys from environment variables or a `.env` file as encrypted
integration secrets, without the keys ever appearing on a command line, in output or in the audit log.

**Files**

| Path | Purpose |
|---|---|
| `backend/app/cli.py` | `SECRET_ENV_VARS`, `CONFIG_ENV_VARS`, `parse_env_file()`, `load_secrets()`, the `load-secrets` command |
| `backend/tests/integration/test_cli_secrets.py` | Encryption at rest, idempotency, config handling, no key in output or audit |

**How it works**

- Each recognised variable maps to an integration name and kind. Empty variables are `skipped`.
- A new integration row is created if needed; an existing row of another kind gives `error:kind_mismatch`.
- `MISP_BASE_URL` is merged into the `misp` integration's non-secret config and checked by `validate_config()`.
- If the stored secret (decrypted) and the config are unchanged, the result is `unchanged` and nothing is written.
- Otherwise `set_secret()` encrypts the key and `audit.record(action="integration.update", actor_id="cli:load-secrets")`
  logs only flags and config key names.
- The command prints a JSON map of results and exits 1 if any result starts with `error:`.

**Key code**

`backend/app/cli.py`, the variable map:

```python
# environment variable -> (integration name, integration kind)
SECRET_ENV_VARS: dict[str, tuple[str, str]] = {
    "NVD_API_KEY": ("nvd", "nvd"),
    "ABUSECH_AUTH_KEY": ("abusech", "abusech"),
    "OTX_API_KEY": ("otx", "otx"),
    "HIBP_API_KEY": ("hibp", "hibp"),
    "MISP_API_KEY": ("misp", "misp"),
}
# environment variable -> (integration name, config key); applied together with that integration's secret
CONFIG_ENV_VARS: dict[str, tuple[str, str]] = {
    "MISP_BASE_URL": ("misp", "base_url"),
}
```

`backend/app/cli.py`, `_load_secrets()`:

```python
async def _load_secrets(args: argparse.Namespace) -> int:
    env = dict(os.environ)
    if args.env_file:
        env.update(parse_env_file(args.env_file))
    results = await load_secrets(env)
    print(json.dumps(results, sort_keys=True))
    return 1 if any(v.startswith("error:") for v in results.values()) else 0
```

**Tests.** `backend/tests/integration/test_cli_secrets.py`: keys are stored encrypted and audited without their
values; a second run reports `unchanged`, writes nothing and keeps `MISP_BASE_URL` in the config; a kind mismatch
is refused; the `.env` parser.

**Try it**

```bash
cd backend
printf 'NVD_API_KEY=%s\nHIBP_API_KEY=%s\n' '<nvd api key>' '<hibp api key>' > /tmp/sentinel-keys.env
uv run python -m app.cli load-secrets --env-file /tmp/sentinel-keys.env && rm /tmp/sentinel-keys.env
sc "$API/api/v1/integrations" | jq '.[] | {name, kind, has_secret, secret_fingerprint}'   # integrations:read
```

---

## Step 5: Vulnerabilities module

Merge `8b4c5fc` (feat/vulns, 25 commits), then `617f12c` (shared stats in `backend/app/vulns/stats.py`;
`vuln.kev_added` only for KEV listings from the last 14 days).

**Goal.** Run feeds reliably (runner, locks, scheduling, `/feeds`) and turn NVD and CISA KEV data into a CVE
catalogue matched against the organization's software inventory, with ATT&CK techniques synced weekly.

**Files**

| Path | Purpose |
|---|---|
| `backend/app/feeds/runner.py` | `run_feed()`: one run of one source (lock, processing record, `FeedRun`, batches, failure accounting) |
| `backend/app/feeds/locks.py` | `source_lock()`: per-source Postgres advisory lock |
| `backend/app/feeds/status.py` | `feed_status()`, `is_due()`, `configured_integrations()` |
| `backend/app/feeds/tasks.py` | `sentinel.feeds.schedule` (every minute) and `sentinel.feeds.pull`; `enqueue_pull()` seam |
| `backend/app/feeds/seeds.py` | `FEED_SEEDS`: one `feed_sources` row per key, inserted once |
| `backend/app/feeds/schemas.py` | `/feeds` models |
| `backend/app/vulns/nvd.py` | `NvdConnector` (CVE API 2.0, windows, pagination, pacing, CVSS precedence) and `NvdCveLookup` |
| `backend/app/vulns/kev.py` | `CisaKevConnector` (keyless, full catalogue every run) |
| `backend/app/vulns/connectors.py` | Registers both connectors and the `vulnerability` sink |
| `backend/app/vulns/sink.py` | `vulnerability_sink()`: merge-upsert, STIX SDO, `vuln.created` / `vuln.kev_added`, asset matching |
| `backend/app/vulns/cpe.py` | CPE 2.3 parsing and version-range comparison |
| `backend/app/vulns/matching.py` | `match_vulnerabilities()`, `rematch_recent()`: CVE-to-asset matches and `vuln.asset_match` |
| `backend/app/vulns/payloads.py` | Event payloads (`vuln_payload`, `kev_payload`, `match_payload`) |
| `backend/app/vulns/stix.py` | Deterministic STIX 2.1 Vulnerability SDO |
| `backend/app/vulns/backfill.py` | KEV backfill: unscored KEV CVEs fetched one by one from NVD |
| `backend/app/vulns/attack.py` | MITRE ATT&CK Enterprise catalogue sync (upsert, never deletes) |
| `backend/app/vulns/tasks.py` | `sentinel.feeds.nvd_backfill_kev`, `vuln_rematch`, `attack_sync` |
| `backend/app/vulns/common.py`, `schemas.py`, `stats.py` | Shared helpers, API models, counters shared with the dashboard |
| `backend/app/api/v1/feeds.py` | `/feeds` health, configuration, manual run, run history |
| `backend/app/api/v1/vulnerabilities.py` | `/vulnerabilities` list, stats, detail, match triage |
| `backend/app/api/v1/attack.py` | `/attack/techniques` lookup |
| `backend/tests/fixtures/vulns/*.json` | Recorded NVD, KEV and ATT&CK payloads |
| `backend/tests/helpers/vulns_factories.py` | Module factories |

**How it works**

- *Scheduling.* Beat runs `sentinel.feeds.schedule` every 60 s; it enqueues `sentinel.feeds.pull` for each enabled
  source that `is_due()`. `POST /feeds/{key}/run` (`feeds:run`) enqueues a manual run and returns 202.
- *A run* (`run_feed`): take the per-source advisory lock (a source already running returns `locked`; a source
  that needs a key and has none is skipped); build a `ProcessingBasis` from the `feed_sources` row
  (`feed_ingest`, LIA reference falls back to `SENTINEL_DEFAULT_LIA_REF`); `open_record()`; insert a `FeedRun`; look
  up the API key with `get_secret()`; then for every `Batch` call the sinks, add the counters, persist the cursor
  and commit. Success closes the record; failure rolls back the open batch, sanitizes the error (keys removed),
  increments `consecutive_failures` and emits `feed.failed`. Both publish `feed.run_finished` for the dashboard.
- *Sources.* `FEED_SEEDS` defines all seven keys with reliability, default confidence and interval. NVD works
  without a key (slower pacing); the abuse.ch feeds need `abusech`; OTX and MISP need their keys; MISP is seeded
  disabled with default TLP amber.
- *Sink.* Invalid CVE ids and scores are rejected; NVD owns description and CWEs while KEV only fills gaps. New CVEs
  emit `vuln.created`; a CVE newly listed in KEV emits `vuln.kev_added` only if CISA listed it in the last 14 days,
  so the first catalogue sync does not flood alerting.
- *Matching.* Each CVE's CPE criteria are compared with `asset_software` (CPE ranges, vendor/product). New rows in
  `vulnerability_matches` emit `vuln.asset_match` with `asset_id` and `match_type`. `vuln_rematch` (daily)
  re-matches KEV CVEs and CVEs modified in the last 120 days against today's inventory.
- *Permissions.* `feeds:read`, `feeds:run`, `feeds:configure` (admin), `vulns:read`, `vulns:write` (match status),
  `attack:read`. Configuration changes and triage are audited.

**Key code**

`backend/app/feeds/runner.py`, `_run()`: one committed transaction per batch.

```python
        async for batch in stream:
            counts = await _apply_batch(base.SinkContext(session=session, source=source, run=run, now=now), batch)
            run.fetched += batch.fetched_count
            run.created += counts.created
            run.updated += counts.updated
            run.rejected += counts.rejected
            run.allowlisted += counts.allowlisted
            if batch.cursor is not None and not auxiliary:
                source.cursor = dict(batch.cursor)
            await session.commit()
            committed_batches += 1
```

`backend/app/vulns/sink.py`, `vulnerability_sink()`: events and matching after the merge.

```python
    for cve_id in ids:
        row = rows[cve_id]
        if cve_id in changed or not row.stix:
            row.stix = stix_vulnerability(row, now=ctx.now, previous=row.stix or None)
        if cve_id in created:
            await _announce(session, "vuln.created", row, vuln_payload(row))
        if row.kev and not was_kev.get(cve_id, False) and _recently_listed(row, ctx.now):
            await _announce(session, "vuln.kev_added", row, kev_payload(row))
    await session.flush()
    await match_vulnerabilities(session, [rows[cve_id] for cve_id in ids], now=ctx.now)
```

`backend/app/vulns/sink.py`, `_recently_listed()`:

```python
def _recently_listed(row: Vulnerability, now: dt.datetime) -> bool:
    """A KEV listing is news only when recent, so the first catalogue sync (~1,800 CVEs) does not flood alerting."""
    if row.kev_date_added is None:
        return True
    return row.kev_date_added >= now.astimezone(dt.UTC).date() - dt.timedelta(days=KEV_ANNOUNCE_DAYS)
```

**Tests**

- `test_feeds_runner.py`, `test_feeds_runner_errors.py`: lifecycle with fake connectors, lawful-basis refusal,
  lock contention, cursor persistence, partial failures, dead-worker cleanup, error sanitizing (keys scrubbed).
- `test_feeds_tasks.py`, `test_feeds_seeds.py`, `test_feeds_api.py`: scheduling, seeds, `/feeds`.
- `test_vulns_nvd.py`, `test_vulns_kev.py`, `test_vulns_cpe.py`, `test_vulns_payloads.py`: parsers against recorded
  payloads, CVSS precedence, CPE ranges.
- `test_vulns_sink.py`, `test_vulns_matching.py`, `test_vulns_backfill.py`, `test_vulns_connectors.py`: merge rules,
  events, matches, backfill, plugin registration.
- `test_vulns_attack.py` (unit and integration), `test_vulns_attack_api.py`, `test_vulns_api.py`, `test_vulns_tasks.py`.

**Try it**

```bash
sc "$API/api/v1/feeds" | jq '.[] | {key, status, has_key, last_success_at}'      # feeds:read
sc -X POST "$API/api/v1/feeds/cisa_kev/run"                                     # feeds:run -> {"queued": true}
sc "$API/api/v1/feeds/cisa_kev/runs?limit=3" | jq '.[] | {status, fetched, created, error}'
# Give the asset software to match, then look at KEV CVEs and stats
sc -X POST "$API/api/v1/assets/$ASSET/software" -d '{"vendor":"apache","product":"log4j","version":"2.14.1"}'
sc "$API/api/v1/vulnerabilities?kev=true&limit=5" | jq '.items[] | {cve_id, cvss_score, open_matches}'
sc "$API/api/v1/vulnerabilities/stats"
sc "$API/api/v1/attack/techniques?q=T1190"                                      # attack:read
```

Offline: `cd backend && uv run pytest tests -q -k "feeds or vulns"`.

---
