# SentinelCTI: the code, step by step

This guide walks through SentinelCTI in the order it was built, as recorded by
`git log --reverse --first-parent main`. Each step says what was added, how it works, which tests prove it and
how to try it. Baseline: `main` at `a195411`. Paths are relative to the repository root unless a section says
otherwise; inside `backend/` code, `app/...` means `backend/app/...`.

Step 12 completes the MVP build; the follow-up backlog is under [Coming next](#coming-next). Steps 13 to 19 build
Module 8, the Central Asia threat feed; the [Module 8 operator checklist](#module-8-operator-checklist) after Step 20
lists, in order, everything an operator switches on, all of it off by default. Step 20 redesigns the web UI.

## Contents

- [What SentinelCTI is](#what-sentinelcti-is)
- [Guardrails](#guardrails)
- [Backend package tree](#backend-package-tree)
- [Setup and running](#setup-and-running): [prerequisites](#prerequisites), [install, test, lint](#install-test-lint),
  [settings](#settings), [database](#database-and-seeds), [processes](#run-the-api-worker-and-beat),
  [API keys](#load-third-party-api-keys), [curl helper](#calling-the-api-from-a-shell)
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
- [Step 12: Deployment](#step-12-deployment)
- [Step 13: Module 8, Central Asia threat feed (Stage 1: foundation)](#step-13-module-8-central-asia-threat-feed-stage-1-foundation)
- [Step 14: Module 8, Stage 2: open-web ingest, region filter, local LLM and incidents](#step-14-module-8-stage-2-open-web-ingest-region-filter-local-llm-and-incidents)
- [Step 15: Module 8, Stage 4: reading Telegram](#step-15-module-8-stage-4-reading-telegram)
- [Step 16: Module 8, Stage 3: publishing to a Telegram channel](#step-16-module-8-stage-3-publishing-to-a-telegram-channel)
- [Step 17: Module 8, Stage 5: image analysis](#step-17-module-8-stage-5-image-analysis)
- [Step 18: Module 8, Stage 6: onion listings](#step-18-module-8-stage-6-onion-listings)
- [Step 19: Module 8, Stage 7: overview, follow-ups and documents](#step-19-module-8-stage-7-overview-follow-ups-and-documents)
- [Step 20: Web UI overhaul](#step-20-web-ui-overhaul)
- [Module 8 operator checklist](#module-8-operator-checklist)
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

From the product brief; they override every other consideration:

- "Monitor only the organization's own assets, domains, brands, and employee/customer accounts that have consented
  or are covered by policy."
- "No tooling that aggregates or profiles arbitrary private individuals by phone number, email, or Telegram handle."
- "GDPR-style data minimization, retention limits, and a lawful-basis field on every check performed."
- "Secrets in Vault or a cloud secrets manager; API keys encrypted at rest."
- "Rate limiting, input validation, OWASP ASVS L2 baseline."

Amendment to the first guardrail (owner-approved 2026-12-02), the boundary of Module 8, the Central Asia threat
feed: **only published threat information, from the admin-approved registry; no scanning, probing or logging into
third-party assets; no contact with actors.** Published information means news, advisories, vendor research, public
channel posts and leak-site listings about threats to third parties in the five countries. The own-assets rule
still governs every active check (HIBP, ASM, brand scans). The optional Telegram reader logs into the
organisation's own dedicated account and only reads (owner decision 2026-12-02). Until a lawyer approves otherwise,
content collected from Telegram reaches no LLM, the local one included.

How the code enforces them, in one line each:

| Guardrail | Enforcement in code |
|---|---|
| Own assets only | `assets.verified_at` plus DB CHECKs such as `hibp_requires_verified_domain`; `_check_monitoring()` in `backend/app/api/v1/assets.py`; `is_monitorable()` in `backend/app/exposure/service.py` |
| No profiling | No endpoint takes an e-mail, phone number or handle as a lookup key; HIBP is queried by verified domain only |
| Lawful basis | `open_record()` / `close_record()` in `backend/app/core/privacy.py`; DB CHECKs `lia_required` and `consent_ref_required` |
| Minimization and retention | `retention_policies` table and `purge_expired()`; e-mails encrypted with a blind index and stored masked for display |
| Secrets | `backend/app/core/crypto.py` (AES-GCM locally or Vault Transit); integration and channel secrets are write-only |
| ASVS L2 | `backend/app/security/` (OIDC + PKCE, server-side sessions, CSRF, RBAC, rate limits, security headers), pydantic bodies with `extra="forbid"` |
| Published information only (Module 8) | Regional sources exist only through the registry (`regional_source_profiles.legal_ref` NOT NULL, created disabled, no onion candidates; onion addresses only as the owner types them in). Web requests go through the host-pinned fetcher `backend/app/regional/fetch.py` (robots.txt, no cookies; 401/403/429 and challenge pages end the run), Telegram requests through the read-only allowlist `backend/app/regional/telegram/allowlist.py`, onion requests through Tor only (`backend/app/regional/darkweb/client.py`: listed paths only, no redirects, forms or links). `redact_text()` in `backend/app/core/redact.py` masks text before `backend/app/regional/sink.py` stores it. The gate `backend/app/regional/llm/gate.py` keeps Telegram content from every model unless `telegram_content_allowed` and a legal reference are both set, and onion content always |
| Off by default (Module 8) | Sources, the LLM, image analysis, the vision step, publishing and LLM summaries in posts all start off (`regional_settings`, `backend/app/models/regional.py`); `ollama-proxy`, `media-worker`, `tor` and `darkweb-worker` run only under their compose profiles (Kubernetes: replicas 0). See the [Module 8 operator checklist](#module-8-operator-checklist) |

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
    ├── reports/               report generators, CSV/PDF rendering, cron schedules, file storage
    └── regional/              Module 8: source registry, connector configs, region dictionary, report sink, IP->country
```

Modules plug in by convention (`backend/app/core/discovery.py`): any package under `app/` may provide `tasks.py`
(Celery tasks and an optional `BEAT_SCHEDULE`), `handlers.py` (outbox handlers registered with `@on(...)`),
`seeds.py` (`async def apply(conn)`) and `connectors.py` (feed connectors and sinks). Every module in
`app/api/v1/` that exposes `router` is mounted under `/api/v1`. No shared registry has to be edited.

## Setup and running

### Prerequisites

- Python 3.12 and [uv](https://docs.astral.sh/uv/); Node.js 20.9 or newer for the frontend; `curl` and `jq`.
- PostgreSQL 16 (the migration creates `pg_trgm`). Tests use a server on `127.0.0.1:55432` (user and password
  `sentinel`); override with `SENTINEL_TEST_PG_URL`.
- Redis 7 for the API and workers (sessions, rate limits, Celery broker, SSE pub/sub); tests use fakeredis.
- An OIDC identity provider for browser logins (Keycloak in development; client `sentinel-web`, realm roles
  `sentinel-admin`, `sentinel-analyst`, `sentinel-viewer`, `sentinel-service-reader`). Step 12 ships a dev realm
  (`deploy/keycloak/realm-sentinel.json`) with the compose stack.
- Optional: OpenSearch 2.x (IOC index), Vault or OpenBao (Transit), an SMTP server.

### Install, test, lint

```bash
cd backend
unset PYTHONPATH                       # a foreign PYTHONPATH breaks the 3.12 venv
export PATH="$HOME/.local/bin:$PATH"
uv sync                                # runtime + dev dependency groups
uv run pytest tests -q -p no:cacheprovider          # full suite, about 100 s on an idle machine
uv run pytest tests/unit/test_rbac.py -q            # one file while iterating
uv run ruff format app tests && uv run ruff check app tests
```

On `main` at `56cd553` the full suite reports **1,512 passed**. `tests/conftest.py` creates a fresh, randomly named
database per session and wipes data after each test. Fixtures: `session`, `sessionmaker`, `client`,
`make_client(role)` (logged in, CSRF and Origin preset), `fake_redis`, `settings_env(**overrides)`; factories in
`tests/helpers/factories.py` and `tests/helpers/<module>_factories.py`. HTTP is mocked with `respx`.

### Settings

`backend/app/config.py` defines one `Settings` class (`env_prefix="SENTINEL_"`, also read from `.env`). Lists and
dicts are JSON, for example `SENTINEL_OIDC_SERVICE_CLIENTS='["siem-connector"]'`. Placeholders in angle brackets
are values you supply; never commit them.

| Variable(s) | Default | Notes |
|---|---|---|
| `SENTINEL_ENVIRONMENT`, `SENTINEL_LOG_LEVEL`, `SENTINEL_LOG_JSON` | `development`, `INFO`, `true` | Environment is `development`, `test` or `production` |
| `SENTINEL_PUBLIC_BASE_URL` | `http://localhost:8088` | Origin the browser uses; the OIDC callback is `<base>/api/auth/callback` |
| `SENTINEL_DATABASE_URL`, `SENTINEL_DATABASE_POOL_SIZE`, `SENTINEL_DATABASE_ECHO` | `postgresql+asyncpg://sentinel_app:<password>@localhost:5432/sentinel`, `10`, `false` | The app connects as the restricted role |
| `SENTINEL_REDIS_URL`, `SENTINEL_CELERY_BROKER_URL` | `redis://localhost:6379/0`, unset | The broker falls back to the Redis URL |
| `SENTINEL_OPENSEARCH_URL`, `_INDEX`, `_USERNAME`, `_PASSWORD`, `_VERIFY_TLS` | unset, `sentinel-iocs`, unset, unset, `true` | No URL disables the IOC index; the index name is an alias |
| `SENTINEL_OIDC_ISSUER`, `SENTINEL_OIDC_DISCOVERY_URL`, `SENTINEL_OIDC_BACKCHANNEL_BASE_URL` | `http://localhost:8080/realms/sentinel`, unset, unset | Discovery defaults to `<issuer>/.well-known/openid-configuration` |
| `SENTINEL_OIDC_CLIENT_ID`, `SENTINEL_OIDC_CLIENT_SECRET` | `sentinel-web`, empty | Secret: `<oidc client secret>`; required in production |
| `SENTINEL_OIDC_SCOPES`, `SENTINEL_OIDC_AUDIENCE`, `SENTINEL_OIDC_ALLOWED_ALGS` | `openid profile email`, unset, `["RS256","PS256","ES256"]` | |
| `SENTINEL_OIDC_SERVICE_CLIENTS` | `[]` | Client ids allowed to call the API with bearer tokens |
| `SENTINEL_OIDC_ROLE_CLAIM`, `SENTINEL_OIDC_ROLE_MAP` | `realm_access.roles`, `{"sentinel-admin": "admin", ...}` | IdP role to platform role |
| `SENTINEL_MFA_REQUIRED`, `SENTINEL_MFA_AMR_VALUES`, `SENTINEL_MFA_ACR_VALUES`, `SENTINEL_OIDC_ACR_VALUES_REQUEST` | `true`, `["mfa","otp","totp","hwk","swk","webauthn"]`, `[]`, unset | Login is refused without a matching `amr`/`acr` |
| `SENTINEL_SESSION_COOKIE_NAME`, `_COOKIE_SECURE`, `_IDLE_TIMEOUT_SECONDS`, `_ABSOLUTE_TIMEOUT_SECONDS` | `__Host-sentinel_session`, `true`, `1800`, `28800` | Prefix `SENTINEL_SESSION` |
| `SENTINEL_ALLOWED_ORIGINS`, `SENTINEL_TRUSTED_PROXY_HOPS` | `[]` (means the public base URL), `0` | Origin check for unsafe methods; client IP from `X-Forwarded-For` |
| `SENTINEL_CRYPTO_PROVIDER` | `local` | `local` (AES-GCM) or `vault` (Transit); production requires `vault` |
| `SENTINEL_LOCAL_MASTER_KEY`, `SENTINEL_BLIND_INDEX_KEY` | unset, unset | `<base64 of 32 random bytes>` each; the master key is required for `local`, the blind-index key (HMAC for e-mails) in production |
| `SENTINEL_VAULT_ADDR`, `_TOKEN`, `_K8S_ROLE`, `_K8S_JWT_PATH`, `_TRANSIT_MOUNT`, `_INTEGRATIONS_KEY`, `_PII_KEY` | unset, unset, unset, service-account token path, `transit`, `sentinel-integrations`, `sentinel-pii` | Token or Kubernetes auth |
| `SENTINEL_RATE_LIMIT_ENABLED`, `SENTINEL_RATE_LIMIT_{READ,WRITE,LOGIN,EXPORT}_PER_MINUTE`, `SENTINEL_MAX_BODY_BYTES` | `true`, `300`, `60`, `10`, `5`, `1048576` | Per subject and bucket; 429 with `Retry-After` |
| `SENTINEL_HTTP_TIMEOUT_SECONDS`, `SENTINEL_HTTP_MAX_RESPONSE_BYTES`, `SENTINEL_USER_AGENT` | `30.0`, `67108864`, `SentinelCTI/0.1 (security-operations)` | Outbound HTTP |
| `SENTINEL_OUTBOUND_PROXY_URL`, `SENTINEL_OUTBOUND_ALLOW_PRIVATE_HOSTS` | unset, `[]` | Egress proxy; SSRF guard exceptions |
| `SENTINEL_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD`, `_STARTTLS`, `_TLS`, `_FROM` | unset, `587`, unset, unset, `true`, `false`, `sentinel@localhost` | Password: `<smtp password>` |
| `SENTINEL_REPORT_STORAGE_DIR`, `SENTINEL_DEFAULT_LIA_REF` | `/data/reports`, `LIA-SENTINEL-001` | Reports and audit anchors; LIA reference written on system checks |
| `SENTINEL_REGIONAL_IPCOUNTRY_ENABLED`, `SENTINEL_REGIONAL_IPCOUNTRY_URL` | `false`, the RIPE NCC `delegated-ripencc-extended-latest` URL | Module 8 IP-to-country refresh; off until the file's terms of use are cleared |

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

Migrations run as the schema owner. The baseline grants the application role (Postgres setting
`sentinel.app_role`, default `sentinel_app`) read and write on all tables except `UPDATE`, `DELETE` and `TRUNCATE`
on `audit_log` and any write on `audit_chain_head`. The models have not changed since, so it covers every module.

### Run the API, worker and beat

```bash
cd backend
uv run uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000
uv run celery -A app.workers.celery_app worker -Q default,feeds,alerts,notify,reports,maintenance
uv run celery -A app.workers.celery_app beat          # exactly one beat process
```

`GET /api/health/live` returns `{"status": "ok"}`; `GET /api/health/ready` checks Postgres and Redis (503 when
degraded). In development the OpenAPI UI is at `/api/docs`. Beat drives everything periodic, including the outbox
dispatcher every 5 seconds, so without a worker and beat no alerts are created. Other commands:
`python -m app.cli dispatch` (drain the outbox once), `verify-audit` (exit 1 if the chain is broken), `purge`.

### Load third-party API keys

```bash
cd backend && uv run python -m app.cli load-secrets --env-file ../.env   # or only from the environment
# {"abusech": "skipped", "hibp": "set", "misp": "skipped", "nvd": "unchanged", "otx": "skipped"}
```

See [Step 4](#step-4-cli-load-secrets). Admins can also use `PUT /api/v1/integrations/{name}`.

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

- `ARCHITECTURE.md`: §1 maps each guardrail to an enforcement point; §2 lists the components; §3 the flows later
  steps implement (feeds M1, breach exposure M2, alerting M7, reports, analyst access); §4 the security design
  (RBAC, hash-chained audit, envelope encryption, ASVS L2); §5 the scoring used in code.
- `DATA_MODEL.md` defines every table that `backend/app/models/` creates in Step 2, including `processing_records`
  (lawful basis) and the insert-only `audit_log`.
- Module numbers: 1 threat feeds, 2 breach exposure, 7 alerting and reporting; 3 to 6 are later phases.

**Key code.** The alert risk formula, `docs/ARCHITECTURE.md` §5.3, implemented later in `backend/app/core/risk.py`:

```text
base         = 10 × CVSS base score        # v4.0 → v3.1 → v3.0; unknown → 5.0
asset_factor = 0.6 + 0.1 × criticality     # 1 → 0.7 … 5 → 1.1; no asset → 0.9
bonus        = +15 if in CISA KEV, +5 if known ransomware use
risk         = clamp(round(base × asset_factor + bonus), 0, 100)
severity     = critical ≥ 90 · high ≥ 70 · medium ≥ 40 · low ≥ 15 · info
```

**Tests.** None (documents only); `backend/tests/unit/test_risk.py` later tests this formula.

**Try it.** Open `docs/architecture.html` in a browser and read `docs/ARCHITECTURE.md` §3 next to each step.

## Step 2: Backend foundation

Commit `8d31785`.

**Goal.** Everything the modules build on: configuration, encryption, browser and machine authentication, RBAC,
the tamper-evident audit trail, lawful-basis records and retention, the transactional outbox, all ORM tables, and
the asset, integration, audit, privacy and user APIs.

**Files** (under `backend/`)

| Path | Purpose |
|---|---|
| `pyproject.toml`, `uv.lock`, `pyrightconfig.json` | Dependencies, pytest and ruff settings |
| `app/main.py`, `app/config.py`, `app/db.py`, `app/logging_config.py` | `create_app()`; `Settings`; async engine and `get_session`; JSON logging with secret scrubbing |
| `app/security/oidc.py`, `app/security/sessions.py` | OIDC relying party (discovery, PKCE, token validation, `extract_roles`, `mfa_satisfied`); `SessionStore` in Redis |
| `app/security/rbac.py`, `app/security/deps.py` | `Role`, `PERMISSIONS`, `Principal`; `resolve_principal`, `require()`, `authenticated()`, `public()`, CSRF/Origin checks |
| `app/security/middleware.py` | Pure ASGI middleware: request context, security headers, rate limits, body-size limit |
| `app/api/auth.py`, `app/api/health.py` | `/api/auth/login`, `/callback`, `/logout`, `/me`; `/api/health/live`, `/ready` |
| `app/api/errors.py`, `app/api/pagination.py`, `app/api/v1/__init__.py` | `ApiError` envelope; `Page[T]` and keyset cursors; `discover_routers()` |
| `app/api/v1/assets.py` | Asset inventory, verification, software; the route template for later modules |
| `app/api/v1/{integrations,audit,privacy,users}.py` | Write-only integration secrets; audit browse and verify; processing records and retention; users |
| `app/core/crypto.py`, `app/core/vault.py` | AES-GCM or Vault Transit encryption, `BlindIndex`, `mask_email`, `secret_fingerprint`; Vault client |
| `app/core/integrations.py` | `get_secret`, `set_secret`, `clear_secret`, `validate_config` |
| `app/core/audit.py`, `app/core/privacy.py` | `record()`, `record_independent()`, `verify_chain()`; `ProcessingBasis`, `open_record()`, `close_record()`, `purge_expired()` |
| `app/core/events.py` | `emit()`, `dispatch_pending()`, `on()`, `publish_realtime()` (Redis channel `sentinel:events`) |
| `app/core/{risk,ssrf,canonical,discovery,redis}.py` | Risk scores; SSRF guard (`validate_url`, `validate_host_port`); canonical asset values; plug-in discovery; Redis client |
| `app/models/`, `app/schemas/foundation.py` | All tables for the foundation and Modules 1, 2 and 7, `ddl.py` (audit chain), `seed.py`; foundation API models |
| `tests/conftest.py`, `tests/helpers/{factories,oidc}.py`, `tests/unit/`, `tests/integration/` | Fixtures, factories, a stub IdP, the tests below |

**How it works**

- *Login (BFF).* `/api/auth/login` keeps a single-use state (nonce, PKCE verifier, return path) in Redis and
  redirects to the IdP; `/callback` validates the ID token, requires MFA (`amr`/`acr`), maps roles through
  `oidc_role_map`, provisions the user just in time and sets the cookie. Tokens never reach the browser.
- *Machine clients* send `Authorization: Bearer <token>`; `service_reader` gets `iocs:read`, `iocs:export`,
  `alerts:read` only.
- *Authorization.* Every route depends on `require("<perm>")`, `authenticated()` or `public()`; a route without a
  decision fails `test_route_permissions.py`. Denials are audited in their own transaction (`authz.denied`).
- *CSRF.* Cookie sessions need `X-CSRF-Token` (the session's token) and an allowed `Origin` on unsafe methods.
- *Audit.* State changes call `await audit.record(...)` in the same transaction. A `BEFORE INSERT` trigger assigns
  a gapless id and chains `hash = sha256(prev_hash || canonical row)`; triggers reject `UPDATE`, `DELETE`,
  `TRUNCATE`. `redact()` strips secret-looking keys; `GET /api/v1/audit/verify` recomputes the chain.
- *Lawful basis.* Every check against an asset or identifier calls `open_record()` with a `ProcessingBasis`, then
  `close_record()`; `result_summary` holds counts and codes only. DB CHECKs `lia_required`,
  `consent_ref_required` and `performer_required` back this up.
- *Retention.* `retention_policies` holds days per data class (for example `processing_records` 1095,
  `audit_log` 2555); `purge_expired()` deletes what is past due unless on legal hold.
- *Events.* `emit()` writes to `event_outbox` in the producer's transaction. `dispatch_pending()` takes due rows
  `FOR UPDATE SKIP LOCKED`, runs each handler in a SAVEPOINT, retries with backoff (5 s to 2 h) and parks an
  event after 8 attempts. Delivery is at least once, so handlers are idempotent.
- *Assets and secrets.* Monitoring flags need a verified asset of the right type (`_check_monitoring` plus DB
  CHECKs; unverify turns them off). Integration secrets are encrypted per name, exposed only as `has_secret` and
  `secret_fingerprint`, never logged or audited.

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

`backend/app/core/privacy.py`, `ProcessingBasis`: the lawful basis attached to every check.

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

- `test_auth_flow.py`: PKCE, state and nonce, single-use state, safe `return_to`, MFA via `amr` or `acr`, logout
  with CSRF, idle and absolute session lifetimes, hashed session ids in Redis.
- `test_route_permissions.py`: every route declares an access decision; only allowlisted routes are public.
- `test_audit_log.py`: gapless append-only chain; modified, deleted and truncated rows are detected.
- `test_privacy.py`, `test_events.py`, `test_http_security.py`: lawful-basis rules and retention with legal hold;
  outbox retry, parking and single processing; headers, limits, CSRF, bearer scopes, audited 403s.
- Also `test_assets_api.py`, `test_integrations_api.py`, `test_governance_api.py` and the unit tests
  `test_{config,crypto,oidc,rbac,risk,ssrf,vault}.py`.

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

## Step 3: Platform runtime

Commit `c12df44`, followed by the fix `f2facca` (beat schedule collection no longer depends on import order).

**Goal.** The runtime the modules share: outbound HTTP with limits, a mailer, Celery with queues and auto-collected
beat schedules, the Alembic baseline with app-role grants, the operational CLI, ATT&CK heuristics, the feed
connector contract and the REST/event contract (`docs/API.md`).

**Files**

| Path | Purpose |
|---|---|
| `backend/app/core/http.py`, `backend/app/core/mailer.py` | `outbound_client()`, `fetch()`, `request_with_retries()`, `redact_url()`; `send_email()` with header-injection checks |
| `backend/app/core/attack_map.py` | `suggest_for_event()`, `suggest_for_threat_types()`, `is_technique_id()` |
| `backend/app/feeds/base.py` | Connector contract: observations, `Batch`, `FeedContext`, `Connector`, `register_connector`, `register_sink`, `load_plugins()` |
| `backend/app/workers/{celery_app,runtime,tasks}.py` | `celery_app`, `QUEUES`, `TASK_ROUTES`; `run_async()`; outbox dispatch, retention purge, audit anchor |
| `backend/app/cli.py` | `seed`, `verify-audit`, `purge`, `dispatch` |
| `backend/alembic.ini`, `backend/migrations/` | Alembic (async, owner URL); baseline `versions/20261125_0001_initial_schema.py` with audit DDL and `GRANTS_SQL` |
| `backend/app/alerting/notify.py` | Contract stub for `enqueue_for_alert` (implemented in Step 9) |
| `docs/API.md` | REST paths, shapes, permissions and domain-event payloads shared with the web UI |
| `backend/tests/integration/test_workers.py`, `backend/tests/unit/test_{attack_map,feeds_base,outbound}.py` | Tests |

**How it works**

- *Outbound HTTP.* `outbound_client()` with `fetch()` or `request_with_retries()` caps response size, retries and
  honors `Retry-After`; `redact_url()` keeps keys out of logs. User-configured destinations (webhooks, SIEM, MISP,
  reset hooks) must also pass `app.core.ssrf.validate_url` / `validate_host_port` at save and send time; redirects
  are never followed.
- *Celery.* Task names are `sentinel.<area>.<action>`; the area picks the queue. Every `app/<pkg>/tasks.py` is
  imported and its `BEAT_SCHEDULE` merged (re-collected after finalize since `f2facca`). Tasks are thin wrappers
  around async functions run by `run_async()`; handlers enqueue through seams such as `enqueue_pull()` that tests
  monkeypatch.
- *Audit anchor.* Daily, `write_audit_anchor()` verifies the chain and appends the head hash to
  `<report_storage_dir>/audit-anchors/<date>.jsonl`, outside the database's control.
- *Feed contract.* `beat/API -> runner -> Connector.fetch(ctx) yields Batch -> sinks persist -> commit`.
  Connectors never touch the database; sinks persist in the runner's transaction and emit events (runner: Step 5).
- *API contract.* `docs/API.md` lists every path, permission, error shape and event payload; modules report any
  deviation.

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

**Tests**

- `test_workers.py`: routes and merged beat schedules (independent of import order), one event loop per worker,
  outbox drain, retention job audit, audit anchor file.
- `test_outbound.py`: no redirects, size caps, retries with `Retry-After`; mailer header-injection checks.
- `test_feeds_base.py` (registration, `Batch` counters) and `test_attack_map.py` (technique suggestions).

**Try it**

```bash
cd backend
uv run python -m app.cli verify-audit      # prints the verification result; exit 1 if broken
uv run python -m app.cli dispatch          # drain the outbox once
uv run celery -A app.workers.celery_app inspect registered   # with a worker running
uv run pytest tests/integration/test_workers.py tests/unit/test_outbound.py -q
```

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

- Each variable maps to an integration name and kind; empty ones are `skipped`, a row of another kind gives
  `error:kind_mismatch`. `MISP_BASE_URL` goes into the `misp` config through `validate_config()`.
- An unchanged secret (compared after decryption) and config give `unchanged` and no write. Otherwise
  `set_secret()` encrypts the key and the audit entry (`integration.update`, actor `cli:load-secrets`) holds only
  flags and config key names.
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

## Step 5: Vulnerabilities module

Merge `8b4c5fc` (feat/vulns, 25 commits), then `617f12c` (shared stats in `backend/app/vulns/stats.py`;
`vuln.kev_added` only for KEV listings from the last 14 days).

**Goal.** Run feeds reliably (runner, locks, scheduling, `/feeds`) and turn NVD and CISA KEV data into a CVE
catalogue matched against the organization's software inventory, with ATT&CK techniques synced weekly.

**Files**

| Path | Purpose |
|---|---|
| `backend/app/feeds/runner.py` | `run_feed()`: one run of one source (lock, processing record, `FeedRun`, batches, failure accounting) |
| `backend/app/feeds/{locks,status,schemas}.py` | `source_lock()` (advisory lock); `feed_status()`, `is_due()`; `/feeds` models |
| `backend/app/feeds/tasks.py`, `backend/app/feeds/seeds.py` | `sentinel.feeds.schedule` and `sentinel.feeds.pull` with the `enqueue_pull()` seam; `FEED_SEEDS` |
| `backend/app/vulns/nvd.py`, `backend/app/vulns/kev.py` | `NvdConnector` (CVE API 2.0, pagination, pacing, CVSS precedence), `NvdCveLookup`; `CisaKevConnector` |
| `backend/app/vulns/connectors.py` | Registers both connectors and the `vulnerability` sink |
| `backend/app/vulns/sink.py`, `backend/app/vulns/stix.py` | `vulnerability_sink()`: merge-upsert, STIX 2.1 SDO, `vuln.created` / `vuln.kev_added`, matching |
| `backend/app/vulns/cpe.py`, `backend/app/vulns/matching.py` | CPE 2.3 parsing and version ranges; `match_vulnerabilities()`, `rematch_recent()` |
| `backend/app/vulns/{payloads,backfill,attack,tasks}.py` | Event payloads; KEV backfill via NVD; ATT&CK catalogue sync; Celery tasks |
| `backend/app/vulns/{common,schemas,stats}.py` | Shared helpers, API models, counters shared with the dashboard |
| `backend/app/api/v1/{feeds,vulnerabilities,attack}.py` | `/feeds`, `/vulnerabilities`, `/attack/techniques` |
| `backend/tests/fixtures/vulns/*.json`, `backend/tests/helpers/vulns_factories.py` | Recorded NVD, KEV and ATT&CK payloads; factories |

**How it works**

- *Scheduling.* `sentinel.feeds.schedule` (every 60 s) enqueues `sentinel.feeds.pull` for each enabled source
  that `is_due()`; `POST /feeds/{key}/run` (`feeds:run`) enqueues a manual run (202).
- *A run* (`run_feed`): per-source advisory lock (busy gives `locked`; a source missing its required key is
  skipped); a `feed_ingest` processing record built from the `feed_sources` row (LIA reference defaults to
  `SENTINEL_DEFAULT_LIA_REF`); a `FeedRun`; the key from `get_secret()`; then per `Batch`: sinks, counters, cursor,
  commit. Failure rolls back the open batch, stores a sanitized error, increments `consecutive_failures` and emits
  `feed.failed`. Every run publishes `feed.run_finished`.
- *Sources* (`FEED_SEEDS`): NVD works without a key (slower pacing), abuse.ch feeds need `abusech`, OTX and MISP
  their own keys; MISP is seeded disabled with TLP amber.
- *Sink.* Rejects malformed CVE ids and scores; NVD owns description and CWEs, KEV only fills gaps. New CVEs emit
  `vuln.created`; a new KEV listing emits `vuln.kev_added` only if CISA added it in the last 14 days, so the first
  catalogue sync does not flood alerting.
- *Matching.* CPE criteria against `asset_software`; each new `vulnerability_matches` row emits `vuln.asset_match`.
  `vuln_rematch` (daily) re-matches KEV CVEs and CVEs modified in the last 120 days.
- *Permissions.* `feeds:read`, `feeds:run`, `feeds:configure` (admin), `vulns:read`, `vulns:write`, `attack:read`.
  `feed.configure`, `feed.run` and `vuln_match.update` are audited.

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

**Tests**

- `test_feeds_runner.py`, `test_feeds_runner_errors.py`: lifecycle with fake connectors, lawful-basis refusal,
  lock contention, cursor persistence, partial failures, dead-worker cleanup, error sanitizing (keys scrubbed).
- `test_feeds_{tasks,seeds,api}.py`; parsers against recorded payloads in `test_vulns_{nvd,kev,cpe,payloads}.py`.
- `test_vulns_{sink,matching,backfill,connectors}.py`: merge rules, events, matches, backfill, registration; plus
  `test_vulns_attack.py`, `test_vulns_attack_api.py`, `test_vulns_api.py`, `test_vulns_tasks.py`.

**Try it**

```bash
sc "$API/api/v1/feeds" | jq '.[] | {key, status, has_key, last_success_at}'      # feeds:read
sc -X POST "$API/api/v1/feeds/cisa_kev/run"                                     # feeds:run -> {"queued": true}
sc "$API/api/v1/feeds/cisa_kev/runs?limit=3" | jq '.[] | {status, fetched, created, error}'
sc -X POST "$API/api/v1/assets/$ASSET/software" -d '{"vendor":"apache","product":"log4j","version":"2.14.1"}'
sc "$API/api/v1/vulnerabilities?kev=true&limit=5" | jq '.items[] | {cve_id, cvss_score, open_matches}'
sc "$API/api/v1/vulnerabilities/stats"; sc "$API/api/v1/attack/techniques?q=T1190"   # attack:read
```

Offline: `cd backend && uv run pytest tests -q -k "feeds or vulns"`.

## Step 6: IOC intelligence module

Merge `929b443` (feat/intel, 17 commits).

**Goal.** Ingest indicators from abuse.ch (URLhaus, MalwareBazaar, ThreatFox), AlienVault OTX and MISP into one
deduplicated, scored IOC store with STIX 2.1, an allowlist, asset matching and an optional OpenSearch index.

**Files** (under `backend/`)

| Path | Purpose |
|---|---|
| `app/intel/{canonical,scoring,stix}.py` | `canonicalize()` (refang, bogons, IDNA, URLs, hashes); `confidence_for()`, `expires_at()`; STIX 2.1 with TLP 2.0 |
| `app/intel/matching.py`, `app/intel/sink.py` | `AllowlistMatcher`, `AssetMatcher`; the `indicator` sink (upsert IOCs and sightings, score, emit events) |
| `app/intel/connectors/` | `urlhaus.py`, `malwarebazaar.py`, `threatfox.py` (key `abusech`), `otx.py`, `misp.py`; registered in `__init__.py` |
| `app/intel/{allowlist,search,opensearch}.py` | Allowlist apply and re-evaluation; Postgres search for `/iocs`; derived OpenSearch index |
| `app/intel/{handlers,decay,tasks,schemas}.py` | `index_ioc`; nightly decay (`sentinel.maintenance.ioc_decay`), weekly `sentinel.feeds.ioc_reindex`; models |
| `app/api/v1/iocs.py`, `app/api/v1/allowlist.py` | The IOC and allowlist endpoints |
| `tests/fixtures/intel/*.json`, `tests/helpers/intel_factories.py` | Recorded feed and OpenSearch payloads; factories |

**How it works**

- Connectors run through the Step 5 runner (one `feed_ingest` processing record per pull) and drop reporter
  names, comments and e-mail-address indicators before yielding.
- The sink handles chunks of up to 2,000 observations: canonicalize (invalid: `rejected`), drop live allowlist
  matches (`allowlisted`), lock existing IOCs, then merge sightings, confidence (noisy-OR over sources times decay),
  TTL, tags, threat types, malware families, ATT&CK ids, the most restrictive TLP and a STIX document.
- Events in the same transaction: `ioc.created`, `ioc.updated` (changed IOCs) and `ioc.asset_match` once per
  (IOC, verified asset): an IP equal to an IP asset or inside a CIDR asset, or a domain or URL host at or below a
  domain or hostname asset. An advisory lock serializes sink batches, decay and allowlist changes.
- OpenSearch is optional and derived: `index_ioc` mirrors changes, the weekly rebuild swaps an alias atomically;
  reads always come from Postgres.
- Nightly decay recomputes confidence, expires IOCs past `expires_at`, releases IOCs whose allowlist entry
  lapsed, emits `ioc.updated` and audits `ioc.decay`. `POST /allowlist` canonicalizes (refusing overly broad
  CIDRs), marks matching IOCs `allowlisted` and audits; `DELETE` re-evaluates; a busy lock gives 503.
- Exports: `stix` (STIX 2.1 bundle) or `csv` (formula-injection safe, at most 50,000 rows).
- Permissions: `iocs:read` (all roles), `iocs:write`, `iocs:export`, `allowlist:write`.

**Key code**

`backend/app/intel/scoring.py`, `noisy_or()` to `confidence_for()` (the sink emits `ioc.created`,
`ioc.updated` and `ioc.asset_match` with `emit()` after its bulk upserts; `app/intel/handlers.py::index_ioc`
consumes the first two):

```python
def noisy_or(evidence: Iterable[tuple[float, int]]) -> float:
    miss = 1.0
    for r, c in evidence:
        weight = min(1.0, max(0.0, r)) * clamp(int(c)) / 100
        miss *= 1.0 - weight
    return 1.0 - miss


def decay(ioc_type: str, days_since_last_seen: float) -> float:
    return 0.5 ** (max(0.0, days_since_last_seen) / HALF_LIFE_DAYS[ioc_type])


def days_between(earlier: dt.datetime, later: dt.datetime) -> float:
    return (later - earlier).total_seconds() / SECONDS_PER_DAY


def confidence_for(
    evidence: Iterable[tuple[float, int]], *, ioc_type: str, last_seen: dt.datetime, now: dt.datetime
) -> Score:
    p = noisy_or(evidence)
    factor = decay(ioc_type, days_between(last_seen, now))
    return Score(base=clamp(round_half_up(100 * p)), confidence=clamp(round_half_up(100 * p * factor)))
```

**Tests**

- Unit: `test_intel_canonical.py` (with property tests), `test_intel_scoring.py`, `test_intel_stix.py` (every
  object parses with `allow_custom=False`), `test_intel_matching.py`, `test_intel_connectors_{abusech,otx_misp}.py`,
  `test_intel_opensearch.py`.
- Integration: `test_intel_sink.py` (dedupe, sightings, confidence, allowlist, asset matches, events),
  `test_intel_{iocs_api,allowlist_api,handlers,opensearch,tasks}.py`.

**Try it**

```bash
sc -X POST "$API/api/v1/feeds/urlhaus/run"                                   # needs the abusech key
sc "$API/api/v1/iocs?type=url&min_confidence=60&limit=5" | jq '.items[] | {id, value, confidence, sources}'
sc "$API/api/v1/iocs/stats"
sc "$API/api/v1/iocs/export?format=stix&type=domain" -o iocs-bundle.json     # iocs:export
sc -X POST "$API/api/v1/allowlist" \
  -d '{"type":"domain_suffix","value":"example.net","reason":"Partner CDN, reviewed by the SOC"}'
sc -X POST "$API/api/v1/iocs/<ioc id>/tags" -d '{"add":["campaign:test"]}'   # iocs:write
```

Offline: `cd backend && uv run pytest tests -q -k intel`.

## Step 7: Alerting module

Merge `913a5cb` (feat/alerting), then `617f12c` (the dashboard reuses the module stats).

**Goal.** Turn domain events into scored, deduplicated alerts through analyst-editable rules, with an alert
lifecycle, a dashboard and a live SSE stream.

**Files** (under `backend/`)

| Path | Purpose |
|---|---|
| `app/alerting/conditions.py` | Rule DSL: field registry per event type, strict validation, pure `evaluate()` and `explain()` |
| `app/alerting/scoring.py`, `templates.py`, `attack.py` | `score_event()` via `app.core.risk`, severity floor/override; alert text and evidence; technique validation |
| `app/alerting/engine.py`, `handlers.py` | `process_event()`; `handle_alert_event` registered for each of `ALERT_EVENT_TYPES` |
| `app/alerting/lifecycle.py`, `realtime.py`, `sse.py` | Transitions, assignment, edits; `publish_after_commit()`; `event_stream()` (15 s keepalive, 300 s max) |
| `app/alerting/{dashboard,stats,queries,schemas,seeds}.py` | Dashboard aggregates, stats, read queries, API models, six default rules |
| `app/api/v1/{alerts,rules,dashboard,stream}.py`, `tests/helpers/alerting_factories.py` | The endpoints; factories |

**How it works**

- Handlers cover exactly the alert-producing types (`ioc.created`, `ioc.asset_match`, `vuln.created`,
  `vuln.kev_added`, `vuln.asset_match`, `exposure.detected`, `feed.failed`); `ioc.updated` never reaches the engine.
- Per event: load enabled rules for the type, resolve `asset_id`, score once (`ARCHITECTURE.md` §5.3), build a
  flat context (`cve.cvss`, asset fields, `risk_score`, `severity`, ...) and evaluate each rule.
- Per match: apply `severity_floor` / `severity_override`, union ATT&CK ids, fingerprint `sha256(rule_id|entity)`.
  An open alert with that fingerprint inside `dedup_window_seconds` absorbs the occurrence (severity only
  escalates, `alert.updated`); otherwise a new alert is inserted in a SAVEPOINT, notified (Step 9), audited
  (`alert.create`) and published (`alert.created`). Event ids in `evidence["event_ids"]` make redelivery a no-op.
- Lifecycle: `new` to `acknowledged`, `in_progress`, `resolved`, `false_positive` or `suppressed`; closed alerts
  reopen to `new`; every change is audited. Rules: optimistic locking (`version`, stale gives 409),
  `/rules/schema` for the UI builder, `/rules/test` dry runs; conditions are validated (depth 5, 50 leaves).
- Alerts derive from checks that already have a lawful basis, so no extra processing record is written; they
  reference personal data only by id or masked form.
- Permissions: `alerts:read` (includes `service_reader`), `alerts:write`, `rules:read`, `rules:write`,
  `dashboard:read` (also `/stream`).

**Key code**

`backend/app/alerting/engine.py`, `_apply()`: dedup or create.

```python
async def _apply(session: AsyncSession, occ: Occurrence) -> Alert | None:
    existing = await _open_alert(session, occ.fingerprint)
    if existing is not None and _seen(existing, occ.event.id):
        return None  # redelivery of an event this alert already absorbed
    if existing is None and await _closed_alert_saw(session, occ):
        return None  # redelivery after the alert was closed: never resurrect it
    window_start = occ.now - dt.timedelta(seconds=occ.rule.dedup_window_seconds)
    if existing is not None and existing.last_seen_at >= window_start:
        return await _record_occurrence(session, existing, occ)
    try:
        async with session.begin_nested():
            alert = _new_alert(occ)
            session.add(alert)
            await session.flush()
    except IntegrityError as exc:
        if not _is_open_fingerprint_conflict(exc):
            raise
        existing = await _open_alert(session, occ.fingerprint)
        if existing is None:
            raise
        if _seen(existing, occ.event.id):
            return None
        return await _record_occurrence(session, existing, occ)
    await notify.enqueue_for_alert(session, alert, occ.rule)
```

`backend/app/alerting/conditions.py`, `evaluate()`:

```python
def evaluate(conditions: Mapping[str, Any], context: Mapping[str, Any]) -> bool:
    """Pure evaluation of a (validated) condition tree against a flat context."""
    if not conditions:
        return True
    if "all" in conditions:
        return all(evaluate(c, context) for c in conditions["all"])
    if "any" in conditions:
        return any(evaluate(c, context) for c in conditions["any"])
    if "not" in conditions:
        return not evaluate(conditions["not"], context)
    return _leaf_matches(conditions, context)
```

**Tests**

- Unit: `test_alerting_conditions.py`, `test_alerting_conditions_properties.py` (hypothesis: generated rules
  validate and obey boolean laws), `test_alerting_{scoring,sse,dashboard}.py`.
- Integration: `test_alerting_engine.py` (create versus dedupe, redelivery), `test_alerting_realtime.py` (never
  published on SAVEPOINT release), `test_alerting_{lifecycle,rules_api,alerts_api,dashboard,dashboard_api,stream_api,seeds}.py`.

**Try it**

```bash
sc "$API/api/v1/rules" | jq '.[] | {name, event_type, enabled}'              # the six default rules
sc -X POST "$API/api/v1/rules/test" -d '{"rule": {"name": "CVSS 9+", "event_type": "vuln.created",
  "conditions": {"field": "cve.cvss", "op": "gte", "value": 9}}, "event": {"event_type": "vuln.created",
  "payload": {"cve_id": "CVE-2021-44228", "cvss_score": 10.0, "kev": true}}}'  # {"matched": true, ...}
sc "$API/api/v1/alerts?status=new&severity=critical&limit=5" | jq '.items[] | {id, title, risk_score}'
sc -X POST "$API/api/v1/alerts/<alert id>/transition" -d '{"to":"acknowledged","note":"Triage started"}'
sc "$API/api/v1/dashboard/summary"; sc "$API/api/v1/dashboard/timeseries?metric=alerts&days=14"
curl -N -H "Cookie: sentinel_session=$SID" "$API/api/v1/stream"               # SSE; Ctrl-C to stop
```

## Step 8: Breach exposure (Module 2)

Merge `4d7b74d` (feat/exposure).

**Goal.** Detect breached employee accounts on the organization's own verified domains through the HIBP domain
search, store them encrypted and scored, and drive them through a triage and password-reset workflow.

**Files** (under `backend/`)

| Path | Purpose |
|---|---|
| `app/exposure/hibp.py` | HIBP API v3 client: domain search, subscribed domains, breach catalogue; typed errors |
| `app/exposure/catalog.py` | Breach catalogue upsert; descriptions sanitized with nh3 |
| `app/exposure/service.py` | `check_domain()`, `run_check()`, `check_all_domains()`; guardrail `is_monitorable()` |
| `app/exposure/workflow.py` | State machine `TRANSITIONS`, accept-risk rules, `expire_accepted_risk()` |
| `app/exposure/reset.py` | Reset providers (`keycloak`, `webhook`, `manual`), `request_reset()`, `complete_reset()` |
| `app/exposure/{stats,schemas,tasks}.py` | Counters shared with the dashboard; API models; `sync_breaches`, `check_domains`, `check_domain`, `expire_accepted_risk` and the `enqueue_check()` seam |
| `app/api/v1/exposures.py`, `app/api/v1/breaches.py` | `/exposures` and `/breaches` |
| `tests/fixtures/exposure/*.json`, `tests/helpers/exposure_factories.py` | Recorded HIBP and Keycloak payloads; factories |

**How it works**

- *Guardrail.* Only verified domain assets with `monitor_hibp` are checked: DB CHECK
  `hibp_requires_verified_domain`, `_check_monitoring()` on the asset API and `is_monitorable()` before every HIBP
  call. No endpoint accepts an e-mail address.
- *Checks.* Daily catalogue sync (04:10) and `check_domains` (04:40), each domain under a `hibp_domain_search`
  record with `system_basis()`. `POST /exposures/check` takes the caller's basis instead (409 if one is running).
- *Ingest.* Per alias and breach (fabricated and spam-list breaches skipped): blind-index HMAC for dedup,
  `encrypt_pii()`, `mask_email()`, `score_exposure()`; new pairs emit `exposure.detected` with the masked address
  only. The record closes with counts; the dashboard push follows the commit.
- *Workflow.* `TRANSITIONS` below; `accepted_risk` needs `exposures:accept_risk` (admin) and ends within 365 days
  (a daily job moves lapsed ones back to `triaged`). Moves are audited as `exposure.transition`, notes masked.
- *Resets.* `keycloak` (`keycloak_admin` integration), `webhook` (HMAC-signed, SSRF-checked, `reset_webhook`) or
  `manual`; `exposures:reset_bulk` (admin) for many.
- *Visibility.* Full addresses need `exposures:read_pii` (audited as `exposure.pii_view`); sensitive breaches are
  `restricted` without `exposures:read_sensitive`.

**Key code**

`backend/app/exposure/service.py`, the guardrail in SQL and Python:

```python
def monitorable_conditions() -> tuple[ColumnElement[bool], ...]:
    """SQL form of the guardrail: verified domain assets with HIBP monitoring enabled."""
    return (Asset.type == "domain", Asset.verified_at.is_not(None), Asset.monitor_hibp.is_(True))


def is_monitorable(asset: Asset | None) -> bool:
    return asset is not None and asset.type == "domain" and asset.verified_at is not None and asset.monitor_hibp
```

`backend/app/exposure/workflow.py`, `TRANSITIONS`:

```python
TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"triaged", "false_positive"}),
    "triaged": frozenset({"reset_requested", "accepted_risk", "false_positive"}),
    "reset_requested": frozenset({"reset_completed", "triaged"}),
    "reset_completed": frozenset({"closed"}),
    "accepted_risk": frozenset({"triaged", "closed"}),
    "false_positive": frozenset({"triaged"}),
    "closed": frozenset(),
}
```

`backend/app/api/v1/exposures.py`, `request_check()`: the caller's lawful basis becomes a processing record.

```python
    basis = privacy.ProcessingBasis.model_validate(body.model_dump(exclude={"asset_id"}))
    record = await privacy.open_record(
        session,
        check_type=service.CHECK_TYPE,
        subject_type="asset",
        subject_ref=str(asset.id),
        basis=basis,
        performed_by=principal.user_id,
        performed_by_system=None if principal.user_id else principal.display,
```

**Tests**

- Unit: `test_exposure_hibp.py` (typed errors, no key leaks), `test_exposure_catalog.py` (HTML allowlist).
- Integration: `test_exposure_service.py` (encrypted, scored exposures, events, processing records),
  `test_exposure_{workflow,reset,api,catalog_sync,stats,tasks}.py`; `test_exposure_alerting_e2e.py` follows a
  detected exposure through the outbox and the real engine to an alert.

**Try it** (needs the `hibp` key from Step 4 and the verified, monitored asset from Step 2)

```bash
sc "$API/api/v1/exposures/domains" | jq '.[] | {domain, verified, monitor_hibp, open_exposures}'
sc -X POST "$API/api/v1/exposures/check" -d "{\"asset_id\": \"$ASSET\",
  \"lawful_basis\": \"legitimate_interests\", \"lia_ref\": \"LIA-SENTINEL-001\",
  \"purpose\": \"Detect compromised employee credentials on our own domain\"}"
sc "$API/api/v1/exposures?status=new&limit=5" | jq '.items[] | {id, email_masked, severity, breach: .breach.name}'
sc -X POST "$API/api/v1/exposures/<exposure id>/transition" -d '{"to":"triaged"}'
sc -X POST "$API/api/v1/exposures/<exposure id>/reset" -d '{"provider":"manual","note":"Helpdesk ticket"}'
sc "$API/api/v1/breaches?q=adobe&limit=3"
```

## Step 9: Outputs: notifications and reports

Merge `608ff60` (feat/outputs).

**Goal.** Deliver new alerts to Slack, e-mail, signed webhooks, syslog CEF and Splunk HEC with retries, and
generate scheduled or ad-hoc CSV and PDF reports.

**Files** (under `backend/`)

| Path | Purpose |
|---|---|
| `app/alerting/notify.py` | `enqueue_for_alert()`: one pending `Notification` per eligible channel of the rule |
| `app/outputs/channels/` | `base.py` (`Channel`, `check_url()`, `post()` with a send-time SSRF check) and `slack`, `mail`, `webhook`, `syslog`, `splunk`, `text` |
| `app/outputs/{cef,messages,sanitize}.py` | CEF rev 25 and RFC 5424 framing; channel-neutral messages; scrubbing |
| `app/outputs/{delivery,tasks,schemas}.py` | `deliver()`, `sweep()`, `backoff_delay()`; `sentinel.notify.*`; `/channels` models |
| `app/reports/{generators,render,schedule}.py` | Aggregates per report type; `render_csv()`, `render_pdf()`; cron and timezone checks (at most hourly) |
| `app/reports/{service,storage,tasks,schemas}.py` | Generation and delivery; file storage; `sentinel.reports.*`; API models |
| `app/api/v1/channels.py`, `app/api/v1/reports.py` | `/channels`, `/report-definitions`, `/reports` |
| `tests/fixtures/outputs/*.json`, `tests/helpers/outputs_factories.py` | Recorded Slack and Splunk responses; factories |

**How it works**

- *Fan-out.* For new alerts only, `enqueue_for_alert()` adds a pending notification per enabled channel whose
  `min_severity` the alert reaches; `ON CONFLICT DO NOTHING` keeps it idempotent.
- *Delivery.* `sweep()` (every 30 s, `SKIP LOCKED`) and `deliver()`: decrypt the channel secret
  (`context=f"channel:{id}"`), send, retry after 30 s, 2 m, 8 m, 30 m, 2 h (jittered); the sixth failure is
  `dead`. Stored errors are sanitized.
- *Channels.* Validated at save time (SSRF checks included) and checked again at send time; no redirects.
  Secrets are write-only. Webhooks send `X-Sentinel-Timestamp` and
  `X-Sentinel-Signature: sha256=HMAC(key, ts + "." + body)`; syslog uses CEF over UDP, TCP or TLS.
- *Reports.* `POST /reports/generate` (202) or `sentinel.reports.schedule` (cron in an IANA timezone, at most
  hourly). Generation opens a `report_generation` record (`system_basis()`), renders, stores
  `<report_storage_dir>/<YYYY>/<MM>/<uuid>.<ext>` with its SHA-256, sets `expires_at` from the `reports`
  retention (90 days) and delivers to the definition's channels.
- *Audit.* `channel.*`, `report_definition.*`, `report.generate`, `report.deliver`, `report.download`.
- Permissions: `channels:read` (admin, analyst), `channels:write` (admin), `reports:read`, `reports:write`.

**Key code**

`backend/app/alerting/notify.py`, `enqueue_for_alert()`:

```python
async def enqueue_for_alert(session: AsyncSession, alert: Alert, rule: AlertRule | None) -> list[Notification]:
    if rule is None or not rule.channel_ids:
        return []
    wanted = list(dict.fromkeys(rule.channel_ids))
    channels = (
        await session.execute(
            select(NotificationChannel).where(NotificationChannel.id.in_(wanted), NotificationChannel.enabled.is_(True))
        )
    ).scalars()
    rank = severity_rank(alert.severity)
    eligible = {c.id for c in channels if severity_rank(c.min_severity) <= rank}
    channel_ids = [cid for cid in wanted if cid in eligible]
    if not channel_ids:
        return []
    stmt = (
        insert(Notification)
        .values([{"alert_id": alert.id, "channel_id": cid, "status": "pending", "attempts": 0} for cid in channel_ids])
        .on_conflict_do_nothing(index_elements=[Notification.alert_id, Notification.channel_id])
        .returning(Notification)
    )
    return list((await session.scalars(stmt)).all())
```

`backend/app/reports/render.py`, `safe_cell()` (`FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")`):

```python
def safe_cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, str) and value.startswith(FORMULA_TRIGGERS):
        return "'" + value
    return value
```

**Tests**

- Unit: `test_outputs_channels.py` (save-time validation including SSRF, `send()` per channel),
  `test_outputs_{cef,messages}.py`, `test_reports_render.py`.
- Integration: `test_outputs_delivery.py` (fan-out, state machine, sweeper), `test_outputs_syslog.py` (local TCP,
  UDP and TLS servers), `test_outputs_channels_api.py`, `test_reports_{generate,api}.py`, and
  `test_outputs_e2e.py` (outbox event to alert to delivered notification).

**Try it**

```bash
# channels:write (admin); the URL must resolve to a public address
CH=$(sc -X POST "$API/api/v1/channels" -d '{"type":"webhook","name":"SOAR intake","min_severity":"high",
  "config":{"url":"<https URL of your webhook receiver>"},"secret":"<signing key, 16+ characters>"}' | jq -r .id)
sc -X POST "$API/api/v1/channels/$CH/test"                                    # {"ok": true} or an error
sc -X POST "$API/api/v1/report-definitions" -d '{"name":"Weekly executive summary",
  "report_type":"executive_summary","format":"pdf","schedule_cron":"0 7 * * 1","timezone":"Europe/Berlin"}'
sc -X POST "$API/api/v1/reports/generate" -d '{"report_type":"kev_exposure","format":"csv"}'
sc "$API/api/v1/reports?limit=5" | jq '.items[] | {id, status, size_bytes, sha256}'
sc -OJ "$API/api/v1/reports/<report id>/download"                             # audited
# route alerts: add the channel id to a rule's channel_ids (PUT /api/v1/rules/{id} with its current version)
```

## Step 10: Security and privacy documents

Merge `35f4d52` (feat/docs), written against `main` at `f801c5f`.

**Goal.** Record the threat model, the data-protection impact assessment and the legitimate-interests
assessment, each tied to code paths and tests, so reviewers can check what is implemented and what is not.

**Files**

| Path | Purpose |
|---|---|
| `docs/THREAT_MODEL.md` | TM-SENTINEL-001: data flows and trust boundaries, STRIDE per flow, abuse cases AC-01 to AC-12, risk register TM-01 to TM-27, OWASP ASVS 4.0.3 L2 map, security test plan |
| `docs/DPIA.md` | DPIA-SENTINEL-001 (GDPR Art. 35): processing per module, lawful basis per check type, proportionality, retention, data-subject rights, risks R-01 to R-10, actions DA-01 to DA-12 |
| `docs/LIA.md` | LIA-SENTINEL-001: purpose, necessity and balancing tests for (A) threat-intelligence ingestion, (B) HIBP monitoring of employee accounts, (C) alerting and reporting |

**How it works (summary)**

- Each control is marked Implemented (path and usually a test), Designed, Planned (feat/web, feat/deploy) or Gap.
  feat/web and feat/deploy have since merged (Steps 11 and 12).
- Threat model: 27 risks, 4 High, 14 Medium, 9 Low. The High ones (TM-01, TM-04, TM-19, TM-20) must close before
  production; TM-01 is that asset verification is an admin attestation (`dns_txt` / `hibp_verified` are not
  checked automatically). Abuse cases range from profiling individuals and HIBP queries for non-owned domains to
  SSRF, feed poisoning, injection, audit tampering and rule-DSL abuse.
- DPIA: `feed_ingest`, `hibp_domain_search` and `report_generation` all rest on legitimate interests under
  `LIA-SENTINEL-001`; it shows how the database enforces the basis, the retention per data class and the open
  actions. Controller and DPO are placeholders.
- LIA: Art. 6(1)(f) holds for all three parts, part B (employee monitoring) only with conditions (DA-01, DA-02,
  DA-04, DA-06, DA-11); sign-off is pending. `SENTINEL_DEFAULT_LIA_REF` writes this reference into every system
  processing record; a material change needs a new reference.

**Key code.** `docs/DPIA.md` §3.2 (first lines) and the constraints it cites in
`backend/app/models/foundation.py`, `ProcessingRecord.__table_args__`:

```markdown
### 3.2 How the database enforces the basis
- `processing_records.lawful_basis` and `purpose` are NOT NULL; `lawful_basis` is limited to the six Art. 6 values; `purpose` must be at least 10 characters.
- `ck_processing_records_lia_required`: `lawful_basis <> 'legitimate_interests' OR lia_ref IS NOT NULL`.
- `ck_processing_records_consent_ref_required`: `lawful_basis <> 'consent' OR consent_ref IS NOT NULL`.
```

```python
    __table_args__ = (
        enum_check("check_type", CHECK_TYPES),
        enum_check("subject_type", SUBJECT_TYPES),
        enum_check("lawful_basis", LAWFUL_BASES),
        enum_check("outcome", PROCESSING_OUTCOMES),
        CheckConstraint("char_length(purpose) >= 10", name="purpose_length"),
        CheckConstraint("lawful_basis <> 'legitimate_interests' OR lia_ref IS NOT NULL", name="lia_required"),
        CheckConstraint("lawful_basis <> 'consent' OR consent_ref IS NOT NULL", name="consent_ref_required"),
        CheckConstraint("performed_by IS NOT NULL OR performed_by_system IS NOT NULL", name="performer_required"),
        Index("ix_processing_records_type_started", "check_type", "started_at"),
    )
```

**Tests.** None new; the documents cite existing ones such as
`tests/integration/test_privacy.py::test_database_rejects_checks_without_a_valid_lawful_basis`.

**Try it.** `grep -n '| TM-' docs/THREAT_MODEL.md` lists the risk register;
`cd backend && uv run pytest tests/integration/test_privacy.py -q` re-runs the cited evidence.

## Step 11: Web frontend

Merge `56cd553` (feat/web, 22 commits).

**Goal.** A Next.js 15 SOC dashboard for every screen in `docs/API.md`, with RBAC-gated actions, a strict CSP,
defanged IOCs and live updates, plus a dependency-free mock API so the UI runs without the backend.

**Files** (under `frontend/`)

| Path | Purpose |
|---|---|
| `package.json`, `package-lock.json` | Next 15.5, React 19, Recharts; scripts `dev`, `build`, `start`, `lint`, `typecheck`, `test`, `mock`, `dev:mock` |
| `next.config.ts` | `output: "standalone"`; rewrites `/api/*` to `SENTINEL_API_ORIGIN` (default `http://localhost:8000`) |
| `src/middleware.ts`, `src/lib/csp.ts` | Per-request nonce CSP and security headers for pages |
| `src/app/` | Pages: `/` (dashboard), `alerts`, `iocs`, `vulnerabilities`, `feeds`, `exposures`, `rules`, `reports`, `channels`, `assets`, `admin/{integrations,audit,privacy,users}` |
| `src/lib/api.ts`, `src/lib/auth.tsx`, `src/lib/permissions.ts` | API client (CSRF, 401 redirect, 429 `Retry-After`); `AuthProvider`, `useCan`, `<Can>` |
| `src/lib/live.tsx`, `src/lib/defang.ts`, `src/components/SafeHtml.tsx` | One `EventSource` with backoff; defanged IOCs; allowlist renderer for breach HTML |
| `src/lib/*.ts`, `src/components/` | State machines, rule-builder model, form checks, types; UI primitives, `ConditionBuilder`, `SecretField` |
| `mock/server.mjs`, `mock/data.mjs` | Mock API for every `docs/API.md` endpoint, with RBAC, CSRF, cursors and SSE |

**How it works**

- The browser talks only to its own origin; Next.js proxies `/api/*`, so the cookie stays first-party and no token
  lives in JavaScript. Unsafe requests send `X-CSRF-Token`; a 401 redirects to `/api/auth/login?return_to=<path>`.
- `AuthProvider` loads `/api/auth/me` once; navigation and actions are hidden without the permission (the backend
  still enforces it). Workflow buttons mirror the backend transition tables; the rule builder round-trips
  `/rules/schema` fields to condition JSON; the exposure check dialog requires a lawful basis.
- IOC values are never links: they are shown defanged (`hxxps[://]example[.]com`); copy buttons copy the original.
- The mock (`MOCK_ROLE=admin|analyst|viewer`, `MOCK_PORT` default 4010) binds to loopback, enforces permissions
  and CSRF like the backend and emits a synthetic alert on the stream every few seconds.

**Key code**

`frontend/src/middleware.ts`, `middleware()`:

```ts
export function middleware(request: NextRequest) {
  const nonce = makeNonce();
  const csp = buildCsp(nonce, { dev: process.env.NODE_ENV !== "production" });

  // Next.js reads the nonce from the request's CSP header and applies it to the scripts it renders.
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  for (const [name, value] of Object.entries(securityHeaders())) response.headers.set(name, value);
  return response;
}
```

`frontend/src/lib/defang.ts`, `defang()`:

```ts
export function defang(value: string, type: string): string {
  const t = type.toLowerCase();
  if (/^(md5|sha1|sha256|sha512|ssdeep|tlsh|hash|file_hash|imphash|ja3|ja3s|jarm)/.test(t)) return value;
  let out = value;
  out = out.replace(/^([a-z][a-z0-9+.-]*):\/\//i, (_m, scheme: string) => `${scheme.replace(/t/gi, "x")}[://]`);
  if (t === "ipv6") out = out.replace(/:/g, "[:]");
  else if (t === "email" || t === "email-addr") out = out.replace(/@/g, "[@]");
  // Dots in the authority part (and in the path's file extensions) are bracketed.
  out = out.replace(/\./g, "[.]");
  return out;
}
```

**Tests.** 102 vitest tests (jsdom) in 14 files under `src/` and `mock/`: the API client (CSRF, 401, 403, 429),
`AuthProvider` and `<Can>`, CSP, defanging, backoff, severity thresholds, alert and exposure state machines, the
rule-builder JSON round trip, the lawful-basis check form, monitoring only on verified assets, cron previews,
downloads, `SafeHtml`, and the mock server (role permissions, CSRF, cursors, 409 on stale rules, masked e-mails).

**Try it**

```bash
cd frontend && npm ci
npm run mock                         # terminal 1: mock API on http://localhost:4010 (MOCK_ROLE=viewer to restrict)
npm run dev:mock                     # terminal 2: UI on http://localhost:3100, proxied to the mock
CSRF=$(curl -s localhost:4010/api/auth/me | jq -r .csrf_token)
curl -s -X POST localhost:4010/api/v1/rules/test -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"rule":{"name":"CVSS 9+","event_type":"vuln.created","conditions":{"field":"cve.cvss","op":"gte","value":9}},
       "event":{"event_type":"vuln.created","payload":{"cve_id":"CVE-2021-44228","cvss_score":10.0}}}'
npm run lint && npm run typecheck && npm test && npm run build      # quality gates, all must pass
```

Against the real backend: API on port 8000, `npm run dev` (3100), backend `SENTINEL_PUBLIC_BASE_URL=http://localhost:3100`.
Container builds must set `SENTINEL_API_ORIGIN` at build time (`next build` bakes the rewrite in).

## Step 12: Deployment

Merge `3d61e2c` (feat/deploy, 6 commits), followed by two fixes on `main`: `c66fc85` (mypy clean, CI `mypy` step
blocking) and `a195411` (vitest 4.1.12 and a postcss override; `npm audit` clean).

**Goal.** Ship SentinelCTI as two hardened images and run it three ways: a local compose stack with MFA logins,
Vault-encrypted secrets and a scripted end-to-end check; Kubernetes manifests for dev and prod; and a CI pipeline
that gates every change.

**Files**

| Path | Purpose |
|---|---|
| *Images* | |
| `backend/Dockerfile`, `backend/.dockerignore` | Python 3.12 slim, build and runtime stages; one image runs api (default CMD), worker, beat, migrate and bootstrap |
| `frontend/Dockerfile`, `frontend/.dockerignore` | Three-stage Node 20 image (deps, build, runtime) running the Next.js standalone server on port 3000 |
| *Compose dev stack* | |
| `docker-compose.yml` | postgres, redis, opensearch, vault, vault-init, keycloak, mailpit, migrate, api, worker, beat, bootstrap, web, proxy |
| `.env.example`, `scripts/gen-env.sh` | Every secret is a `<generate:...>` placeholder; `make gen-env` fills them into a git-ignored `.env` (mode 600) |
| `deploy/postgres/init/10-sentinel-roles.sh` | First-start init: roles `sentinel_owner` (owns database and schema) and `sentinel_app` (runtime) |
| `deploy/vault/init.sh`, `deploy/vault/policy-sentinel-app.hcl` | Transit engine, the two keys, policy `sentinel-app` and the app token |
| `deploy/keycloak/realm-sentinel.json` | Realm `sentinel`: password + OTP browser flow with AMR references, clients, four realm roles, demo users |
| `deploy/proxy/default.conf` | nginx edge: `/api/` to api:8000 (SSE unbuffered), `/` to web:3000, overwrites `X-Forwarded-*`, per-IP rate limit |
| `scripts/e2e_login.py`, `scripts/totp.py` | End-to-end check of the running stack; current TOTP code of a demo user |
| *Kubernetes* | |
| `deploy/k8s/base/` | Namespace, ServiceAccounts, report PVC, Deployments api/web/worker/beat, Jobs migrate/bootstrap, Services, Ingress, NetworkPolicies, PDBs, HPAs |
| `deploy/k8s/overlays/dev/` | Single replicas; in-cluster Postgres, Redis, OpenSearch, Vault (dev mode + `vault-init` Job), Mailpit and their policies |
| `deploy/k8s/overlays/prod/` | Three replicas, images by digest, ExternalSecrets, managed data stores by CIDR (`networkpolicies-patch.yaml`) |
| `deploy/vault/k8s-auth.sh` | Run once by a Vault operator: Transit keys, policies, Kubernetes auth roles `sentinel-app` and `sentinelcti-eso` |
| `scripts/k8s-dev-secrets.sh` | Random Secrets for the dev overlay (no secret lives in git) |
| *CI and tooling* | |
| `.github/workflows/ci.yml` | Jobs `backend`, `web`, `security`, `images`, `manifests` |
| `Makefile` | Entry points (`make help`): stack, database, e2e, tests, lint, typecheck, Kubernetes render/validate, actionlint |
| `scripts/install-tools.sh` | Pinned kubeconform, actionlint and trivy, sha256-verified against the release checksums |
| `deploy/README.md` | Deployment runbook |
| *Fixes after the merge* | |
| `backend/app/alerting/conditions.py`, `backend/app/feeds/runner.py` | `c66fc85`: two unused `type: ignore` comments removed; `ci.yml` drops `continue-on-error` from `mypy` |
| `frontend/package.json`, `frontend/package-lock.json`, `frontend/vitest.config.mts` | `a195411`: vitest 4.1.12, `overrides.next.postcss` 8.5.34; JSX runtime set through `oxc` for vite 8 |

**How it works**

- **Images.** Both run as uid/gid 10001 (`sentinel`) on a read-only root filesystem; the only writable paths are
  `/tmp` (tmpfs or `emptyDir`), `/app/.next/cache` for web and the reports volume `/data/reports`. Base images are
  pinned by digest. The backend installs `uv sync --frozen --no-dev` into `/opt/venv`, byte-compiles `app` and
  `migrations` so nothing writes `__pycache__`, removes pip and applies Debian security updates; its default CMD
  runs uvicorn on `app.main:create_app` (`--factory`, `--proxy-headers`, port 8000), and `FORWARDED_ALLOW_IPS` must
  be narrowed per environment. The web build takes build arg `SENTINEL_API_ORIGIN` (default `http://api:8000`, right
  for compose and for the api Service) and `next build` bakes it into the `/api/*` rewrite; the runtime stage keeps
  only `.next/standalone`, `.next/static` and `public`, deletes npm/npx/yarn/corepack and runs `node server.js`.
  Node 20 is end-of-life; the Dockerfile notes the move to 22 or 24.
- **Compose services and ports.** Only three host ports, all on 127.0.0.1: 8088 edge proxy, 8080 Keycloak, 8025
  Mailpit UI. Networks: `edge` (proxy, api, web; fixed subnet, the proxy's fixed IP `SENTINEL_EDGE_PROXY_IP` is the
  api's `FORWARDED_ALLOW_IPS`), `app` (api, worker, beat, keycloak, mailpit; outbound access) and `data` (postgres,
  redis, opensearch, vault; `internal: true`, no egress). Every service has `restart: "no"`, so the stack never starts
  with the Docker daemon. Backend, web and proxy containers drop all capabilities (`cap_drop: [ALL]`) and set
  `no-new-privileges`. api, worker and beat wait for `migrate` to complete; api and worker also for `vault-init`;
  web waits for a healthy api. The proxy resolves upstreams per request, so `/api` works and `/` returns 502 when
  web is not running. `make up` includes web only when `frontend/package.json` exists (`WEB=0` or `WEB=1` overrides).
- **Compose app settings.** `SENTINEL_MFA_REQUIRED=true`, `SENTINEL_CRYPTO_PROVIDER=vault`, SMTP to Mailpit on 1025,
  `SENTINEL_SESSION_COOKIE_SECURE=false` (plain HTTP dev only). The browser-facing issuer is
  `http://localhost:8080/realms/sentinel`; `SENTINEL_OIDC_DISCOVERY_URL` and `SENTINEL_OIDC_BACKCHANNEL_BASE_URL`
  use the internal host instead (back-channel base `http://keycloak:8080/realms/sentinel`, realm path included), and
  the app swaps the issuer prefix for it.
- **Keycloak OTP and AMR.** Browser flow `sentinel browser`: SSO cookie, or subflow `sentinel browser forms` with
  `auth-username-password-form` then `auth-otp-form`, both REQUIRED for every user. OTP policy: TOTP, HmacSHA1, 6
  digits, 30 s, codes not reusable. Each execution has an authenticator config with `default.reference.value`
  (`pwd`, `otp`) and `default.reference.maxAge` 28800 s; without `maxAge` Keycloak drops the reference. The
  `oidc-amr-mapper` on client `sentinel-web` writes `amr: ["pwd", "otp"]` into ID and access tokens, which passes
  the API's check because `otp` is in the default `SENTINEL_MFA_AMR_VALUES`
  (`mfa, otp, totp, hwk, swk, webauthn`); `SENTINEL_MFA_ACR_VALUES` stays empty. A realm-role mapper puts
  `realm_access.roles` into the ID token (the `SENTINEL_OIDC_ROLE_CLAIM` default).
- **Other realm settings.** `sentinel-web` is confidential with PKCE S256 and redirect URI
  `http://localhost:8088/api/auth/callback`. `siem-connector` is client-credentials only, with audience
  `sentinel-api` and realm role `sentinel-service-reader`. Brute-force protection (5 failures, waits 60 to 900 s),
  password policy (length 12, upper, lower, digit, special, not the username, history 3), access tokens 300 s, SSO
  idle 1800 s and max 28800 s, refresh-token rotation. Demo users `admin`, `analyst`, `viewer` get a password and a
  TOTP credential from `.env` through `${KC_DEMO_*}` placeholders substituted at import; the two client secrets
  likewise.
- **Vault Transit keys.** `vault-init` (compose), the dev overlay's `vault-init` Job and `deploy/vault/k8s-auth.sh`
  (prod) enable `transit` and create `sentinel-integrations` and `sentinel-pii` (`aes256-gcm96`, `derived=true`,
  `exportable=false`), the defaults of `vault_integrations_key` and `vault_pii_key`. Policy `sentinel-app` allows only
  encrypt, decrypt and rewrap on those two keys, plus read on `secret/data/sentinelcti/*`. In compose (and the dev
  overlay) the app uses token `SENTINEL_VAULT_APP_TOKEN`; the root token is used by `vault-init` only. In the prod
  overlay the api, worker, beat and jobs ServiceAccounts log in through Kubernetes auth role `sentinel-app`
  (`SENTINEL_VAULT_K8S_ROLE`) with a projected token, audience `vault`, at `/var/run/secrets/vault/token`
  (`SENTINEL_VAULT_K8S_JWT_PATH`).
- **Database roles and migrate.** The Postgres init script creates `sentinel_owner` and `sentinel_app` and sets
  `sentinel.app_role`, which the baseline migration's `GRANTS_SQL` reads to grant DML. `migrate` runs
  `alembic upgrade head` and then `python -m app.cli seed`, both as `sentinel_owner` through
  `SENTINEL_MIGRATIONS_DATABASE_URL`, because the seed writes `audit_chain_head`, which the app role may not modify.
- **ATT&CK sync and load-secrets at deploy.** `bootstrap` (compose profile `tools`, run by `make up`; in Kubernetes a
  Job) runs `python -m app.cli load-secrets` (Step 4) and then queues `sentinel.feeds.attack_sync` on queue `feeds`.
  Without that first run the ATT&CK catalogue stays empty until the weekly beat entry (Sunday 04:15 UTC). Keys come
  from `.env` (`NVD_API_KEY`, `ABUSECH_AUTH_KEY`, `OTX_API_KEY`, `HIBP_API_KEY`, `MISP_API_KEY`, `MISP_BASE_URL`)
  or the optional Secret `sentinel-integration-keys`; empty ones are skipped. The sync peaks at about 280 MB; the
  worker memory limit is 1 GiB in compose and 1536Mi in Kubernetes.
- **Kubernetes base and overlays.** Namespace `sentinelcti`, ConfigMap `sentinel-config` (MFA required, Vault crypto,
  JSON logs, rate limits), Secrets `sentinel-app-secrets` and `sentinel-migrate-secrets` referenced but never in git.
  api (2 replicas, `maxUnavailable: 0`, probes `/api/health/live` and `/api/health/ready`), web, worker (all queues)
  and beat (exactly one replica, `Recreate`). HPAs: api and web 2 to 6, worker 2 to 8; PDBs `minAvailable: 1`. Job
  `migrate` is an Argo CD PreSync hook and `bootstrap` a PostSync hook. Pods run non-root with
  `readOnlyRootFilesystem`, no privilege escalation, all capabilities dropped, `RuntimeDefault` seccomp and
  `automountServiceAccountToken: false`. Dev overlay: one replica, HPA 1 to 2, PDBs removed, host
  `sentinel.localtest.me`, data stores labelled `sentinelcti.io/datastore=<name>`, Secrets from
  `scripts/k8s-dev-secrets.sh`. Prod overlay: `SENTINEL_ENVIRONMENT=production`, three replicas, images by digest,
  outbound HTTP through an egress proxy (`SENTINEL_OUTBOUND_PROXY_URL`, `HTTPS_PROXY`, `NO_PROXY`). Every
  `*.example.com` host, RFC 5737 CIDR and `sha256:000...` digest is a placeholder to replace.
- **NetworkPolicies (TM-21).** `default-deny-all` (ingress and egress) and `allow-dns`, then `web-ingress` and
  `api-ingress` from ingress-nginx (api also from web), `web-egress-api`, `app-egress-datastores` (api, worker, beat,
  migrate, bootstrap to 5432, 6379, 9200, 8200; prod patches in IP blocks), `egress-proxy` (api, worker, bootstrap to
  port 3128) and `worker-egress-smtp-syslog` (587/465 and 6514/514 per destination, because SMTP and syslog cannot
  use an HTTP proxy).
- **ExternalSecrets (prod).** ServiceAccount `sentinel-external-secrets`, SecretStore `vault-sentinelcti` and
  ExternalSecrets `sentinel-app-secrets`, `sentinel-migrate-secrets` and `sentinel-integration-keys`, read from Vault
  KV `secret/sentinelcti/{app,migrations,integrations}` through Vault role `sentinelcti-eso` (read-only).
- **Deploy order** (`deploy/README.md`): Vault, then Secrets, then the `migrate` Job, then api, web, worker and beat,
  then the `bootstrap` Job.
- **CI jobs** (push to `main`, pull requests, manual; token `contents: read`; actions pinned by commit SHA):
  `backend` (`uv sync --frozen`, `ruff check`, `ruff format --check`, `mypy app`, which blocks since `c66fc85`,
  `pytest` against a Postgres 16 service container); `web` (`npm ci`, lint, typecheck, test, build); `security`
  (Bandit medium+, Semgrep `p/python`, `p/typescript` and `p/owasp-top-ten`, pip-audit on the locked runtime
  dependencies, `npm audit --omit=dev --audit-level=high`); `images` (builds both images, Trivy fails on fixable
  CRITICAL/HIGH, CycloneDX SBOMs uploaded as artifact `sbom-cyclonedx`); `manifests` (`make k8s-validate`,
  `actionlint`). Known gap (TM-19): no cosign signatures, SLSA provenance or signature-enforcing admission policy.

**Key code**

`docker-compose.yml`, extension field `x-backend` (shared by migrate, api, worker, beat and bootstrap):

```yaml
x-backend: &backend
  image: sentinelcti/backend:dev
  build:
    context: ./backend
  restart: "no"
  user: "10001:10001"
  read_only: true
  tmpfs:
    - /tmp:size=64m,mode=1777
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  networks: [app, data]
```

`deploy/keycloak/realm-sentinel.json`, `authenticatorConfig` (referenced by the two executions of
`sentinel browser forms`):

```json
  "authenticatorConfig": [
    {
      "alias": "sentinel amr pwd",
      "config": { "default.reference.value": "pwd", "default.reference.maxAge": "28800" }
    },
    {
      "alias": "sentinel amr otp",
      "config": { "default.reference.value": "otp", "default.reference.maxAge": "28800" }
    }
  ],
```

`docker-compose.yml`, service `migrate`:

```yaml
  migrate:
    <<: *backend
    restart: "no"
    # Both steps run as the schema owner: the seed writes audit_chain_head, which the app role may not modify.
    command: ["sh", "-c", 'alembic upgrade head && SENTINEL_DATABASE_URL="$$SENTINEL_MIGRATIONS_DATABASE_URL" python -m app.cli seed']
    environment:
      <<: *backend-env
      SENTINEL_MIGRATIONS_DATABASE_URL: postgresql+asyncpg://sentinel_owner:${SENTINEL_DB_OWNER_PASSWORD:?run make gen-env}@postgres:5432/sentinel
    depends_on:
      postgres: { condition: service_healthy }
    networks: [data]
```

**Tests and verification.** No new unit tests; the backend and frontend suites are unchanged.

- `make e2e` runs `scripts/e2e_login.py` against the running stack, one line per check, stopping at the first
  failure. It checks readiness through the proxy; the viewer's raw ID token (`amr` contains `otp`,
  `realm_access.roles` is `["sentinel-viewer"]`, the issuer); an analyst login through the BFF (code + PKCE + TOTP)
  whose `/api/auth/me` permissions equal `app.security.rbac` and whose `PUT /api/v1/integrations/nvd` gets 403; an
  admin `PUT` of the same integration that is stored as `vault:` ciphertext with no plaintext in Postgres; an
  `auth.login` audit entry with `mfa=true` and the client IP from `X-Forwarded-For`; a `siem-connector`
  client-credentials token that reads `/api/v1/alerts` but gets 403 on `/api/v1/integrations`; logout (then 401);
  and, unless `E2E_WEB=0`, the web UI's per-request nonce CSP (exactly one header, none added at the edge). Since
  Module 8 Stage 7 a regional step runs before logout ([Step 19](#step-19-module-8-stage-7-overview-follow-ups-and-documents);
  `E2E_REGIONAL=0` skips it).
- `make k8s-validate` renders both overlays with `kubectl kustomize` into `out/k8s/{dev,prod}.yaml` and runs
  kubeconform `-strict` against Kubernetes 1.31.0. At `a195411`: dev 45 resources, prod 36, all valid.
- `make actionlint` lints `.github/workflows/ci.yml`; clean at `a195411`.
- After the fixes, `mypy app` (run by `make typecheck` and CI) reports no issues in 156 source files, and
  `cd frontend && npm audit` finds 0 vulnerabilities.

**Try it** (Docker with Compose v2, `openssl`, and `uv` for `make e2e` and `make totp`)

```bash
make gen-env                  # .env from .env.example with random secrets (refuses to overwrite; FORCE=1 does)
make up                       # build, start, wait until healthy (300 s), then make bootstrap
make e2e                      # OIDC + TOTP login, RBAC, Vault ciphertext, Module 8 pages and web CSP checks
make totp USER=analyst        # current TOTP code of a demo user
make ps                       # service status; make logs S=api follows one service
make down                     # stop, keep volumes (make clean also deletes them)
make tools                    # kubeconform and actionlint into ~/.local/bin, sha256-verified
make k8s-validate             # render out/k8s/{dev,prod}.yaml and validate them
make actionlint               # lint the GitHub Actions workflow
```

While the stack runs, open `http://localhost:8088` and log in as `analyst` with `KC_DEMO_ANALYST_PASSWORD` from
`.env` and the code from `make totp`. Mail sent by the app lands in Mailpit at `http://localhost:8025`. The Keycloak
admin console is at `http://localhost:8080`, user `KEYCLOAK_ADMIN_USER` in the master realm.

**The dev Vault forgets its keys on restart.** Compose runs Vault in dev mode, which keeps everything in memory:
after `make down`, `docker compose stop` or a host reboot, `vault-init` creates new Transit keys and every secret
encrypted before can no longer be decrypted. `make up` runs `load-secrets`, which stores the keys from `.env` again
(result `replaced`). What is not in `.env` must be redone: keys entered on the Integrations page (ransomware.live
among them) are entered again; the regional feed channel is disabled again and re-enabled under Channels; and the
Telegram reader needs `make telegram-login` again (the old session still shows under Settings → Devices in a
Telegram app: end it there). Until then, runs that need such a secret fail with a Vault decrypt error. Production
uses a persistent Vault (BACKLOG RG-17).

## Step 13: Module 8, Central Asia threat feed (Stage 1: foundation)

Branch `feat/regional-1-foundation` (first commit `fd615a6`), built on `main` at `6b58ebb`; now merged.

**Module 8 at a glance.** Steps 13 to 19 build Module 8, one stage per branch and step, in merge order: Stage 1
foundation (this step), Stage 2 open-web ingest and the local LLM (Step 14), Stage 4 reading Telegram (Step 15),
Stage 3 publishing (Step 16), Stage 5 image analysis (Step 17), Stage 6 onion listings (Step 18), and Stage 7 the
overview, follow-ups and documents (Step 19). Its boundary is the amendment to guardrail 1 (see
[Guardrails](#guardrails)): only published threat information, from the admin-approved registry; no scanning,
probing or logging into third-party assets; no contact with actors. Everything that collects, analyses or
discloses starts off; the [Module 8 operator checklist](#module-8-operator-checklist) switches it on, in order.
Design: ARCHITECTURE §1, §3.1a–§3.1g and §4.5; security: THREAT_MODEL AC-13 to AC-20; privacy: DPIA §8.2 and LIA
Part D; plan: BACKLOG RG-01 to RG-16.

**Goal.** Lay the ground for a feed of *published* threat information about Uzbekistan, Kazakhstan, Kyrgyzstan,
Tajikistan and Turkmenistan without collecting anything yet: let one connector type serve many sources, mask
personal data before anything is stored, keep an admin-approved source registry with a legal reference per source,
store collected reports as masked and deduplicated items, and give analysts a region dictionary that will decide
in Stage 2 what is about Central Asia. Stage 1 registers no regional connector, so no regional source can run.

**Files** (under `backend/` unless noted)

| Path | Purpose |
|---|---|
| `app/feeds/base.py` | `ReportObservation` (title, text, url, external_id, published_at, language), the `report` sink kind, `connector_available()` |
| `app/feeds/runner.py`, `app/feeds/locks.py` | Runs look up the connector by `feed_sources.connector` and pass the source's `config`; `CHECK_TYPE_BY_MODULE` picks `regional_watch` for regional sources; `lock_key()` hashes the source key into a signed int8 advisory lock |
| `app/core/redact.py` | `redact_text()` → `Redaction(text, counts)`: e-mails, UZ/KZ/KG/TJ/TM phones, Luhn-valid cards, PINFL/IIN/BIN, passports, secrets, street addresses; IOCs and CVE ids are protected and survive byte-for-byte |
| `app/models/regional.py`, `migrations/versions/20261203_0002_regional_foundation.py` | Seven tables (below), the `feed_sources` columns `connector`, `module`, `config`, and migration 0002 with a full downgrade |
| `app/core/privacy.py`, `app/models/foundation.py` | Check types `regional_watch`, `darkweb_watch`, `media_analysis`; data classes and purge for `regional_items` (180 d) and `regional_tombstones` |
| `app/regional/sink.py` | `@register_sink("report")`: `html_to_text()`, `prepare()`, `clean_url()`, per-source dedup, `regional.item_created` |
| `app/regional/connector_configs.py` | Pydantic configs per connector (`rss`, `html`, `gdelt`, `ransomwarelive`, `telegram_web`, `telegram_mtproto`, `onion`); `validate_source_config()` rejects secrets and runs the SSRF check |
| `app/regional/dictionary.py` | `fold()` (apostrophes, NFKC, casefold, Cyrillic→Latin for ru/uz/kk/ky/tg), `normalize_term()`, `Matcher` with spans and per-country `score()`, `get_matcher()` cached on a DB stamp |
| `app/regional/seeds.py` | 29 verified source candidates, about 156 dictionary terms (countries, capitals, cities, TLDs, organizations, sourced actors), the settings row |
| `app/regional/registry.py`, `app/regional/schemas.py`, `app/api/v1/regional.py` | Registry service, API models and the `/regional` router |
| `app/regional/ipcountry.py`, `app/regional/tasks.py` | RIPE delegated-extended parser, `lookup_country()`, `refresh()`; task `sentinel.regional.refresh_ip_country` (not scheduled) |
| `app/security/rbac.py` | `regional:read`, `regional:review`, `regional:dictionary`, `regional:configure` |
| `frontend/src/app/regional/{items,sources,dictionary,settings}/page.tsx`, `frontend/src/components/regional/` | Regional nav group, approve/reject dialogs, term form, dictionary test box, masked item list, module settings |
| `tests/helpers/regional_factories.py` | Factories for profiles, candidates, terms and items |

New tables: `regional_source_profiles` (1:1 with a regional `feed_sources` row: type, country focus, language,
publication policy, `legal_ref`, approver), `regional_source_candidates`, `regional_dictionary_terms`,
`regional_items`, `regional_item_tombstones`, `regional_settings` (single row) and `ip_country_ranges`. Details are
in `docs/DATA_MODEL.md` §8.

**How it works**

- *One connector, many sources.* `feed_sources.key` is now any `^[a-z0-9][a-z0-9_]{0,47}$` key and `connector`
  names the implementation. The seven built-in feeds keep `connector = key` and `module = 'intel'`; regional sources
  have `module = 'regional'` and a non-secret `config` validated per connector. `GET /feeds?module=` filters; the
  intel UI and the dashboard's feed health show intel sources only. Enabling a source whose connector is not
  registered answers `409 connector_unavailable`, both on `/feeds/{key}` and on `/regional/sources/{key}/enable`.
- *Masking before storage.* `prepare()` strips HTML with nh3, masks body, title, URL and external id with
  `redact_text()`, cuts the title (500) and snippet (1000) on word boundaries, drops tracking parameters from the URL
  and hashes it, and fingerprints `title + snippet`. Raw text never reaches the database, the outbox or a log.
  `contains_personal_data` and `redaction_counts` record what was masked, never the values.
- *Dedup.* Per source by `external_id`, then by `url_sha256`, in the database and inside the batch; a re-sighting
  only moves `last_seen_at`. New items get `retention_until` from the `regional_items` policy and emit
  `regional.item_created` with ids only.
- *Registry.* `POST /regional/sources` or approving a candidate creates a disabled source and its profile: a
  `legal_ref` is mandatory, the approver and time are recorded, the publication policy defaults from the module
  settings by reliability, the lawful basis is `legitimate_interests` with `SENTINEL_DEFAULT_LIA_REF`. Changing the
  config resets the cursor. Candidates with `connector = 'onion'` cannot exist (DB CHECK).
- *Dictionary.* Terms are matched on folded text. Terms of five or more characters match inflected forms (up to six
  extra word characters, so "Toshkentdagi" matches Tashkent), shorter terms match whole words only, TLD and domain
  terms match host names and bare mentions such as ".uz zone". `score()` sums the weights of distinct terms per
  country (capped at 100; region-wide terms under `*`). Seeded terms keep stable uuid5 ids and cannot be deleted
  (`409 seeded_term`); disable them instead. Actor and campaign terms need a `source_ref`.
- *Settings.* `PUT /regional/settings` replaces the policy per reliability, thresholds, digest, global critical
  switch and LLM block. Turning `telegram_content_allowed` on needs a `legal_ref`; both directions are audited as
  `regional.settings.telegram_content_allowed`.
- *IP to country.* `parse_delegated()` reads allocated/assigned IPv4 and IPv6 rows into CIDRs; `lookup_country()`
  returns the most specific range. `refresh()` refuses to run unless `SENTINEL_REGIONAL_IPCOUNTRY_ENABLED` is true.
- *Audit.* `regional.source.{create,update,enable,disable}`, `regional.candidate.{approve,reject}`,
  `regional.dictionary.{create,update,delete}`, `regional.settings.update`. `/dictionary/test` is neither audited
  nor logged.

**Key code**

`backend/app/regional/sink.py`, `prepare()`:

```python
def prepare(observation: ReportObservation) -> PreparedItem | None:
    counts: Counter[str] = Counter()

    def masked(value: str) -> str:
        result = redact_text(value)
        counts.update(result.counts)
        return result.text

    body = masked(html_to_text(observation.text, limit=MAX_BODY_INPUT))
    title = masked(html_to_text(observation.title, limit=MAX_TITLE_INPUT))
    title = cut_words(title, MAX_TITLE) if title else cut_words(body, MAX_TITLE)
    if not title:
        return None
    snippet = cut_words(body, MAX_SNIPPET)
    url = clean_url(observation.url)
    url = masked(url) if url else None
    ...
    return PreparedItem(..., content_sha256=sha256_hex(f"{title}\n{snippet}".casefold()), redaction_counts=dict(counts))
```

`backend/app/feeds/locks.py`, `lock_key()`:

```python
def lock_key(source_key: str) -> int:
    digest = hashlib.sha256(LOCK_NAMESPACE + source_key.encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)
```

**Tests**

- Unit: `test_redact.py` (every category, IOC and CVE preservation, idempotence, hypothesis),
  `test_feeds_framework.py`, `test_regional_connector_configs.py`, `test_regional_dictionary.py` (Uzbek Latin and
  Cyrillic, Russian, Kazakh, false-positive guards, spans, the score cap), `test_rbac.py`.
- Integration: `test_feeds_multi_source.py` (two sources on one connector with separate cursors, runs and locks),
  `test_migrations.py` (upgrade, downgrade to 0001 and back, and a drift check of the ORM against the migrated
  schema), `test_regional_models.py`, `test_regional_privacy.py`, `test_regional_sink.py` (no raw PII in any
  table or event), `test_regional_api.py`, `test_regional_ipcountry.py`.
- Frontend: `src/lib/regional.test.ts`, `src/app/regional/regional.test.tsx` (nav gating, approve needs a legal
  reference, reject needs a reason, settings are admin only, Telegram content needs a legal reference, actor terms
  need a source reference) and a regional case in `mock/server.test.mjs`.
- `pytest` deselects the `live` marker by default (`-m "not live"` in `addopts`).

**Try it**

```bash
cd backend && uv run alembic upgrade head && uv run python -m app.cli seed     # as in Setup: 0002, candidates, terms
sc "$API/api/v1/regional/candidates?status=proposed" | jq '.[] | {id, key, connector, suggested_reliability}'
# regional:configure (admin): approve a candidate into a disabled source
sc -X POST "$API/api/v1/regional/candidates/<candidate id>/approve" -d '{"legal_ref":"<your legal reference>"}'
sc -X POST "$API/api/v1/regional/sources/<key>/enable"          # 409 connector_unavailable until Stage 2
sc -X POST "$API/api/v1/regional/dictionary/test" -d '{"text":"Toshkentdagi bank mijozlariga fishing hujumi"}' \
  | jq '{scores, relevant}'
cd frontend && npm run mock & npm run dev:mock                   # then open /regional/sources as admin
```

## Step 14: Module 8, Stage 2: open-web ingest, region filter, local LLM and incidents

Branch `feat/regional-2-ingest`, built on `main` at `18ba163` (Stage 1 merged); now merged too.

**Goal.** Collect published Central Asia threat reports from approved RSS/HTML sources, GDELT and ransomware.live;
keep only what concerns UZ, KZ, KG, TJ or TM; classify it with rules and, when allowed, a local model; cluster the
reports into incidents with a confidence that counts independent sources; and show them to analysts.

**Files** (under `backend/` unless noted)

| Path | Purpose |
|---|---|
| `migrations/versions/20261204_0003_regional_ingest.py`, `app/models/regional.py` | `regional_incidents`, `llm_cache`, `llm_usage_daily`; new item columns and statuses; keyword terms with a category; `feed_runs.stats` |
| `app/regional/fetch.py` | Fetch policy for every regional request: pinned hosts, same-host redirects only, robots.txt (rss/html; 4xx allows, 5xx/timeouts fail closed), per-host spacing, size caps, conditional GET, sanitized errors |
| `app/regional/connectors/{rss,html,gdelt,ransomwarelive,common}.py` | The four connectors (defusedxml for XML, selectolax for HTML) |
| `app/regional/registry.py`, `app/regional/connector_configs.py` | Keyed `ransomwarelive` sources locked to publication `never`; `html` sources need their selector profile before enabling |
| `app/regional/pipeline/` | `language`, `extract` (CVE, defanged IOCs, mentions), `simhash`, `region`, `classify`, `summary`, `cluster`, `assets`, `process` |
| `app/regional/llm/` | `base` (types, errors), `prompts`, `ollama`, `fake`, `validate`, `cache`, `budget`, `lock`, `gate`, `service`, `gateway` (the ollama-proxy app) |
| `app/regional/tasks.py`, `app/regional/handlers.py` | `sentinel.regional.pull/process/process_pending` on queue `regional`; `vuln.kev_added` → global-critical incident |
| `app/vulns/backfill.py`, `app/vulns/tasks.py` | `sentinel.feeds.nvd_lookup_cves`: NVD lookup for CVE ids named in reports |
| `app/api/v1/regional.py`, `app/regional/schemas.py` | Incidents, review, LLM status, new settings fields |
| `app/regional/egress.py`, `app/cli.py` | `python -m app.cli egress-allowlist` |
| `app/alerting/*`, `app/core/risk.py` | Alert event type `regional.asset_match` (fields, scoring, templates, evidence) |
| `scripts/regional_llm_eval.py` | Live evaluation on synthetic snippets (docs/REGIONAL_LLM_EVAL.md) |
| `docker-compose.yml`, `.env.example`, `deploy/k8s/` | `ollama-proxy` (profile `llm`), worker on queue `regional`, `regional-worker` Deployment and policies |
| `frontend/src/app/regional/` | Incident feed `/regional`, detail `/regional/incidents/[id]`, LLM section in settings |

**How it works.** See ARCHITECTURE §3.1b. In short: a run stores masked items, then `process` scores each item
for the region (deleted and tombstoned below the borderline), extracts CVEs and defanged IOCs, classifies with rules,
asks the local model only when every condition holds, clusters into an incident and refreshes its noisy-OR
confidence, summary and severity, and emits `regional.asset_match` for verified assets.

**Tests**

- Unit: `test_regional_pipeline_units.py` (language, extraction, SimHash, region tables in seven languages with
  neighbour and ambiguous-word distractors, rules, victim key, template summary), `test_regional_llm.py` (schema,
  prompt injection neutralization, Ollama success/invalid/timeout/unreachable/refused, post-validation, Telegram
  gate, in-flight lock, gateway allowlist/body cap/streaming), connector and fetch tests with respx and synthetic
  fixtures (`tests/fixtures/regional/`), alerting parity for `regional.asset_match`.
- Integration: `test_regional_pipeline.py` (tombstones, borderline with the LLM off and on, fallbacks, cache, cap,
  Telegram gate, post-validation, SimHash/CVE/IOC/victim clustering, noisy-OR family independence, claims, IOC
  attribution, NVD queue, asset matches, idempotency, KEV global-critical, task chunking and routing),
  `test_regional_api.py` (incidents, review, LLM status, settings), `test_regional_privacy.py` (purge of incidents
  and the LLM cache), `test_regional_egress.py`, `test_route_permissions.py`.
- Live (deselected by default): `tests/unit/test_regional_llm_live.py`, one call.
- Frontend: `src/app/regional/regional.test.tsx` (feed filters and badges, detail page with review buttons only for
  `regional:review`, CVE links, LLM status card and the new settings fields), `src/lib/regional.test.ts`,
  `src/app/vulnerabilities/vulnerabilities.test.tsx` (`?cve=`), and regional incident cases in
  `mock/server.test.mjs`.

**Try it**

```bash
cd backend && uv run alembic upgrade head && uv run python -m app.cli seed
# 1. approve and enable a source (regional:configure)
sc -X POST "$API/api/v1/regional/candidates/<candidate id>/approve" -d '{"legal_ref":"<your legal reference>"}'
sc -X PATCH "$API/api/v1/regional/sources/<key>" -d '{"config":{"url":"https://<publisher>/news/","item_selector":"article","title_selector":"h2","link_selector":"h2 a"}}'   # html only
sc -X POST "$API/api/v1/regional/sources/<key>/enable"
python -m app.cli egress-allowlist          # production: put these FQDNs on the Squid allowlist
# 2. the ransomware.live key (admin, integrations:write); it never goes into .env
sc -X PUT "$API/api/v1/integrations/ransomwarelive" -d '{"kind":"ransomwarelive","secret":"<key>","enabled":true}'
# 3. the local LLM (host): the model must already be on the host; it is never pulled by the stack
ollama pull qwen3.5:9b                      # once, on the host, by its operator
echo 'SENTINEL_REGIONAL_LLM_URL=http://host.docker.internal:11434' >> .env
docker compose --profile llm up -d          # starts ollama-proxy on 172.17.0.1:11434 next to the stack
sc "$API/api/v1/regional/llm/status" | jq '{configured, reachable, model_present, today, max_daily_calls}'
#    then Regional settings → LLM enabled (or PUT /regional/settings with llm.enabled=true)
# 4. watch the feed
sc -X POST "$API/api/v1/feeds/<key>/run"    # regional sources go to the regional queue
sc "$API/api/v1/regional/incidents?country=UZ" | jq '.items[] | {title, category, severity, confidence, is_claim}'
cd backend && uv run python scripts/regional_llm_eval.py --rules-only   # the no-model baseline
```

## Step 15: Module 8, Stage 4: reading Telegram

Branch `feat/regional-4-telegram`, built on `main` at `8a28352` (Stages 1 and 2 merged); now merged too. Stage 3
(publishing) comes later: the owner chose to build Stage 4 first.

**Goal.** Read public Telegram channels about Central Asia security as two more regional connectors. `telegram_web`
(the default) reads the public web preview `https://t.me/s/<username>` and needs no account. `telegram_mtproto`
reads the same channels through a separate reader account (Telethon) when the preview is not enough. Both keep only
the message id, date, masked text, message link and attachment hashes. Owner decision of 2026-12-02: the MTProto
login is allowed before the lawyer's answer to L7 (DPIA §8.2.7, BACKLOG RG-04/RG-10); Telegram content still reaches no
LLM unless an admin allows it with a legal reference.

**Files** (under `backend/` unless noted)

| Path | Purpose |
|---|---|
| `migrations/versions/20261205_0004_regional_telegram.py` | integration kinds `telegram_mtproto`, `telegram_session`; `feed_sources.next_run_at`; `regional_items.has_media`, `media_sha256` |
| `app/regional/telegram/allowlist.py` | The read-only Telethon request allowlist (`check_request`), `ForbiddenTelegramMethod` for everything else |
| `app/regional/telegram/client.py` | `GuardedTelegramClient` (no updates, no automatic flood sleep), the single-client slot (asyncio lock + advisory lock), flood handling, `TelethonReader` |
| `app/regional/telegram/observe.py` | The minimisation boundary: post → `ReportObservation` (username, id, date, text, link, media flag/hashes only) |
| `app/regional/telegram/web.py` | t.me/s parser (selectolax); removes author, forward, reply, reaction and view markup first |
| `app/regional/telegram/login.py`, `app/cli.py` | `telegram-login` / `telegram-logout`; `load-secrets` reads `TELEGRAM_API_ID` + `TELEGRAM_API_HASH` |
| `app/regional/connectors/telegram_{web,mtproto}.py` | The two connectors (cursor `min_id`, ≤ 100 messages per run) |
| `app/feeds/runner.py`, `app/feeds/status.py` | Connector-declared integrations as extra secrets (scrubbed from errors); `next_run_at` back-off |
| `app/api/v1/regional.py`, `app/regional/registry.py` | `GET /regional/telegram/status`; Telegram source rules (`telegram_channel`, policy `review`, login needed to enable MTProto) |
| `Makefile`, `docker-compose.yml`, `.env.example` | `make telegram-login`, `make telegram-logout`; `TELEGRAM_API_ID`/`TELEGRAM_API_HASH` for the bootstrap container |
| `deploy/k8s/base/networkpolicies.yaml` | Commented `telegram-reader` egress example (Telegram IP ranges) |
| `frontend/src/app/regional/` | Telegram source creation, Settings → Telegram reader card, Telegram badge, media badge and message link |

**Use the web preview (no account)**

1. Regional → Sources → New source: connector `telegram_web`, channel username (e.g. `example_channel`; a leading
   `@` or a `https://t.me/...` link is reduced to the username), a legal reference. The source type is fixed to
   `telegram_channel` and the publication policy defaults to `review`.
2. Enable it and regenerate the proxy allowlist: `python -m app.cli egress-allowlist` now lists `t.me`.
3. Run it (`POST /feeds/<key>/run`). The first run pages back with `?before=` up to 100 posts; later runs read only
   posts newer than the cursor. Check once that the stored items match the channel page (BACKLOG RG-13: the
   selectors were built without contacting Telegram).

**Set up the reader account (MTProto, optional)**

1. Create a **separate** Telegram account for the reader, never a personal one; a separate SIM is recommended.
   Telegram may limit or ban accounts it considers abusive, and the ban should cost only the reader (DPIA §8.2.7).
2. Sign in with that account at https://my.telegram.org → "API development tools", create an application and copy
   `api_id` and `api_hash`.
3. Put them in the host's `.env` (never commit it):
   ```bash
   TELEGRAM_API_ID=<api_id>
   TELEGRAM_API_HASH=<api_hash>
   ```
4. `make load-secrets`: stores both, Vault-encrypted, as integration `telegram_mtproto` (result `set`; `error:incomplete`
   if only one is set). You can then delete them from `.env`.
5. `make telegram-login`, on the host, in a terminal: it runs `python -m app.cli telegram-login` in a one-off worker
   container with a TTY. Type the reader's phone number, the code Telegram sends, and the two-step password if the
   account has one; nothing is echoed and none of it is stored. It prints exactly `logged in as <first name> (session
   stored)` and stores only the session, Vault-encrypted, as integration `telegram_session` (audit `telegram.login`).
6. Regional → Settings → Telegram reader shows whether the credentials and the session are present, the account's
   first name, the login time and the last flood wait; it never shows a secret.
7. Add a source with connector `telegram_mtproto` and the channel username as above, then enable it (409
   `telegram_not_logged_in` until steps 4–5 are done). Private invite links need `invite_approval_ref` and still fail
   with `invite_join_not_implemented`: the reader never joins anything (BACKLOG RG-11).

**Log out**

`make telegram-logout` ends the session on Telegram (`auth.logOut`) and deletes `telegram_session` (audit
`telegram.logout`); it prints `logged out (session deleted)`. If Telegram cannot be reached, the stored session is
deleted anyway and you are told to end it from an official app: Settings → Devices. To rotate the API credentials,
change `.env` and run `make load-secrets` again.

**After the dev stack restarts.** The dev Vault keeps its keys in memory, so a restart makes the stored session
unreadable (see "The dev Vault forgets its keys on restart" under Step 12). `make up` stores the API credentials
from `.env` again; run `make telegram-login` once more, then end the old session in a Telegram app (Settings →
Devices). `make telegram-logout` on an unreadable session deletes it here and says the same; `make telegram-login`
with unreadable API credentials asks for `make load-secrets` first. Each login is a new authorisation for the
account, so keep the stack running while the reader is in use rather than stopping it every day.

**Limits and failures.** One MTProto client per deployment (advisory lock), interval at least 900 s, at most 100
messages per run. A flood wait of up to 60 s is slept; a longer one fails the run with `telegram_flood_wait`, and the
scheduler skips the source until `next_run_at`. Groups and unknown or private channels fail with
`telegram_channel_unavailable`. Errors never contain the api_hash, session, phone number or code. In Kubernetes,
MTProto needs direct egress to Telegram's ranges (ARCHITECTURE §4.5, BACKLOG RG-12); Compose does not restrict it.

**Tests**

- Unit: `tests/unit/test_regional_telegram.py` (configs, t.me/s parsing with synthetic fixtures under
  `tests/fixtures/regional/telegram/`, paging and cursor, host pinning, the allowlist including every forbidden
  category, minimisation, media hashes, flood handling and `min_id` in the reader, connector failures).
- Integration: `tests/integration/test_regional_telegram.py` (API rules, runs end to end with a fake reader, flood
  pause and `next_run_at`, the single-client lock, the Telegram→LLM gate end to end, status endpoint, items and
  incidents, egress, `load-secrets`, login/logout CLI with a fake client, a random-secret leak test over errors,
  logs and audit), plus `test_migrations.py` (0004 up and down) and `test_route_permissions.py`.
- Frontend: Telegram cases in `src/app/regional/regional.test.tsx` and `src/lib/regional.test.ts`, and the Stage 4
  case in `mock/server.test.mjs`. No test contacts Telegram.

## Step 16: Module 8, Stage 3: publishing to a Telegram channel

Branch `feat/regional-3-publish`, built on `main` at `d253e36` (Stages 1, 2 and 4 merged); now merged too.

**Goal.** Post Central Asia incidents to the organisation's Telegram channel through a bot: high and critical
incidents at once, everything else in a daily digest at 09:00 Asia/Tashkent. Publishing is **off by default**; the
policy and the review queue work while it is off, but nothing is sent. Owner defaults: Telegram-sourced incidents
are posted only after an analyst approves them, ransomware.live is never posted, and the victim is named only with
`victim_disclosure = named` (set by `regional:review`) **and** a reliability A–B source or two independent source
families; otherwise the post says sector + country.

**Files** (under `backend/` unless noted)

| Path | Purpose |
|---|---|
| `migrations/versions/20261206_0005_regional_publish.py` | `telegram` channel type, `regional_settings.publishing`, the incident `publish_*` columns, `regional_publications`, retention class (730 d) |
| `app/outputs/channels/telegram.py` | `TelegramChannel`: save-time bot checks (`getMe`, `getChat`, `getChatMember`), `send_text` (HTML, no link preview, replies), alert `send`; token hygiene |
| `app/core/http.py` | `redact_url` masks `/bot<token>` paths and drops userinfo |
| `app/regional/publish/policy.py` | The publication matrix and the most-restrictive combination (pure functions) |
| `app/regional/publish/render.py` | Bot API HTML: escaping, defanging, labels, emoji, hashtags, the single link, the 4096 limit |
| `app/regional/publish/sender.py` | Decide, plan (one post per incident and channel), send (throttle, 429, backoff, dead letter), updates as replies |
| `app/regional/publish/digest.py` | The daily digest (idempotent per local date, injectable clock) |
| `app/regional/tasks.py` | Beat entries `sentinel.regional.publish_due` and `sentinel.regional.digest` (every minute) |
| `app/api/v1/regional.py`, `app/regional/schemas.py` | Review queue, approve / reject / edit-summary, publication log, publishing switch |
| `app/cli.py`, `Makefile`, `docker-compose.yml`, `.env.example` | `load-secrets` creates the disabled feed channel from `TELEGRAM_BOT_TOKEN`/`TELEGRAM_CHANNEL_ID`; `make regional-smoke` |
| `app/regional/egress.py` | `api.telegram.org` in the generated allowlist while an enabled `telegram` channel exists |
| `frontend/src/app/regional/review/`, `publications/`, `settings/`, `frontend/src/app/channels/` | Review page, publication log, publishing switch, `telegram` channel form |

**1. Create the bot.** In Telegram, open @BotFather and send `/newbot`. Give it a display name and a username that
ends in `bot` (5–32 Latin letters, digits and underscores; the username cannot be changed later). BotFather replies
with the token, a string like `<digits>:<letters, digits, - and _>`. Anyone holding it controls the bot: do not paste
it into chats, tickets or screenshots. If it leaks, send `/token` to BotFather for a new one and repeat step 3.

**2. Create the channel and add the bot.** Create a channel (a public `@username` is simplest; a private channel needs
its numeric `-100…` id). In the channel's administrators, add the bot and give it **only** the right to post
messages (Bot API `can_post_messages`); switch every other right off. The bot needs nothing else: it never reads the
channel, edits or deletes messages, or invites anyone.

**3. Store the token and create the feed channel.** On the host, in `.env` (never commit it):
```bash
TELEGRAM_BOT_TOKEN=<token from BotFather>
TELEGRAM_CHANNEL_ID=@your_channel        # or -100<digits> for a private channel
```
Then run `make load-secrets`. It stores the token Vault-encrypted as the secret of a **disabled** notification
channel "Telegram regional feed" (`type telegram`, `min_severity high`, config `{chat_id, regional_feed: true}`) and
reports `"telegram_channel": "set"` in its JSON output (`unchanged` on a rerun, `error:incomplete` if only one
variable is set, `error:invalid_value` for a malformed token or channel id). It does not contact Telegram. A changed token or channel
id disables the channel again, so it is re-checked when you enable it. You can then remove both lines from `.env`.

**4. Enable the channel.** Channels → "Telegram regional feed" → Edit → Enabled → Save. Saving checks the bot with
the Bot API (`getMe`, `getChat`, `getChatMember`) and refuses with the reason: token rejected (401), chat not found,
not a channel, the bot is not an administrator, or it may not post. In Kubernetes, regenerate the egress allowlist
first: `python -m app.cli egress-allowlist` now lists `api.telegram.org`.

**5. Smoke test (owner consent only).** `make regional-smoke CONFIRM=yes` checks the bot again and sends **one**
test post to the channel; without `CONFIRM=yes` it refuses and sends nothing. Delete the test post afterwards if you
want. This is the only command that posts by hand; the tests never contact Telegram.

**6. Turn publishing on.** Regional → Settings → "Publishing to Telegram" → Turn publishing on (admin,
`regional:configure`, audited). Only incidents seen from now on are posted, plus incidents an analyst approves; the
backlog is never flooded into the channel. Turning it off stops all sending at once; queued posts wait and are
dropped if not sent within 24 hours of being planned.

Below the switch, "Use LLM summaries in automatic posts" stays **off** by default: a post or digest line that no
analyst approved carries the template summary (category, severity, countries, CVEs, claim flag, source count),
never the local LLM's text, which could repeat a name or overstate a claim. Approved incidents and summaries an
analyst wrote are posted as reviewed. Turning the option on (with a confirmation; audited) lets automatic posts
carry the LLM summary; leave it off unless the owner decides otherwise (DPIA §8.2.6).

**Daily work.**
- Regional → Publication review (`regional:review`): incidents that need a decision (Telegram sources, uncorroborated
  claims, weak sources), with a plain-text preview of the post as it will go out once approved (including the LLM
  summary, which approval allows). Approve (optionally name the victim, offered only
  when the sources allow it), Reject, or Edit summary (the Uzbek text is masked and kept as the analyst's).
- Regional → Publications (`regional:read`): every post, update (a reply to the original post) and digest, with
  status, attempts, Telegram message ids and sanitized errors. `dead` means it failed `MAX_ATTEMPTS` times.
- Updates: a sent post gets a reply when the severity rises or a claim is confirmed; an incident that was approved
  goes back to the review queue first.

**Limits and failures.** One message per second per chat; a 429 waits Telegram's `retry_after` and pauses the chat.
Posts are at most 4096 characters after entity parsing (the summary is shortened). A disabled channel, a rejected
or no-longer-publishable incident, or a row older than 24 hours fails without a request. Errors and logs never
contain the token.

**Tests**

- Unit: `tests/unit/test_regional_publish_policy.py` (every matrix cell, most restrictive wins, Telegram never
  `auto`, ransomware.live/onion `never`, victim naming), `tests/unit/test_regional_publish_render.py` (Hypothesis:
  only allowed tags, every entity valid, ≤ 4096; defanging, the single link, labels), `tests/unit/test_outputs_telegram.py`
  (bot checks and their errors, 429 `retry_after`, token never in errors, URLs or logs).
- Integration: `tests/integration/test_regional_publish.py` (one post per incident, publishing off sends nothing,
  review-only Telegram, ransomware.live never, backlog and approvals, 429 and dead letter, throttle, updates as
  replies, nothing in `alerts`/`notifications`, digest time zone, once per date, approvals in the digest, purge),
  `test_regional_publish_api.py` (queue, approve/reject/never, scheduling, summary masking, log, switch, Telegram
  channel through `/channels` with a leak check), `test_regional_publish_cli.py` (`load-secrets`, smoke consent),
  `test_regional_egress.py`, `test_migrations.py` (0005 up and down) and `test_route_permissions.py`. The Bot API
  is mocked with respx; tokens are random per test.
- Frontend: `src/app/regional/publish.test.tsx`, the navigation case in `regional.test.tsx`, and the Stage 3 case in
  `mock/server.test.mjs`.

## Step 17: Module 8, Stage 5: image analysis

Branch `feat/regional-5-media`, built on `main` at `024064d` (Stages 1-4 merged); now merged too.

**Goal.** Read what images attached to Central Asia reports say (a defacement banner, a leak-claim screenshot, a
phishing page) without keeping the images: download them into a quarantine, re-encode them without metadata in a
sandbox, OCR them in seven languages, mask the text, keep a personal document or a list of people away from every
LLM, and optionally describe clean images with the local vision model. Everything is **off by default**: the
admin switch `regional_settings.media.enabled` (and a second one for the vision model) and the `media-worker`
service (compose profile `media`). The UI shows only what was derived from an image, never the image.

**Files** (under `backend/` unless noted)

| Path | Purpose |
|---|---|
| `migrations/versions/20261207_0006_regional_media.py` | `regional_media`, `regional_items.media_urls`, `regional_settings.media` (off), retention classes `regional_media_files` (7 d) and `regional_media_derived` (180 d) |
| `app/regional/media/policy.py` | Which image URLs may be kept (Telegram CDN for `telegram_web`, the source's own hosts for `rss`/`html`, ≤ 4 per item) and what a file must look like (JPEG/PNG/WebP, type + magic, no trailing data or ZIP, ≤ 5 MB) |
| `app/regional/media/intake.py` | `sentinel.media.intake`: claim the URLs, fetch through the host-pinned fetcher, dedupe by sha256, quarantine, queue processing |
| `app/regional/media/sandbox.py`, `decode.py` | rlimited child processes (address space, CPU, file size, open files, no core, wall clock, minimal environment); the Pillow decoder that writes a metadata-free PNG or a thumbnail |
| `app/regional/media/ocr.py`, `detect.py` | Tesseract in the sandbox (`rus+eng+uzb+uzb_cyrl+kaz+kir+tgk`); the MRZ / identity-document / people-list detector |
| `app/regional/media/vision.py`, `process.py` | The optional vision call (Ollama `images`) and its post-validation; `sentinel.media.process` from decode to vision |
| `app/regional/media/storage.py`, `purge.py`, `tasks.py` | The quarantine volume, `sentinel.media.purge` (deadlines, stale rows, lost tasks, disk sweep), the media tick |
| `app/regional/telegram/web.py`, `connectors/rss.py`, `connectors/html.py`, `sink.py`, `pipeline/process.py` | Image references from the web preview, RSS/Atom enclosures and `og:image`; URLs kept only while analysis is on; intake queued for kept items |
| `app/core/privacy.py`, `app/regional/publish/` | Retention branches for files and derived rows; incidents with a personal-data image capped at `review` |
| `app/api/v1/regional.py`, `app/regional/schemas.py` | `GET /regional/items/{id}`, media rows on incident items, `PUT /regional/settings/media` |
| `app/regional/llm/gateway.py` | `ollama-proxy` body cap 256 KB → 6 MB (a base64 image) |
| `Dockerfile`, `../docker-compose.yml`, `../deploy/k8s/`, `../.github/workflows/ci.yml` | `media-worker` image target, compose profile `media`, Kubernetes `media-worker` (replicas 0) with its PVC and policies, CI OCR job and image scan |
| `frontend/src/components/regional/MediaList.tsx`, `frontend/src/app/regional/{items,incidents,settings}/` | Image rows on items and incident reports; the Image analysis card with its two switches |

**1. Start the media worker.**
```bash
docker compose --profile media up -d
docker compose --profile media ps media-worker     # healthy after about 30 s
```
The first run builds `sentinelcti/media-worker:dev` from the Dockerfile target `media-worker` (Debian trixie with
`tesseract-ocr` 5.5 and the `eng`, `rus`, `uzb`, `uzb-cyrl`, `kaz`, `kir` and `tgk` packs; there is no Turkmen
language data). The build fails if a pack is missing. `make up` does not start it. The worker consumes only the
`media` queue, runs read-only as uid 10001 with a 256 MB `/tmp`, keeps files in the `media` volume, and is on the
`data` network plus its own `media-egress` network (no api, Keycloak or Mailpit there).

**2. Switch image analysis on.** Regional → Settings → Image analysis → "Analyse attached images" (admin,
`regional:configure`; confirmed and audited as `regional.settings.media`). From then on, kept reports from enabled
`telegram_web`, `rss` and `html` sources carry up to four image URLs, and the media worker fetches them. Reports
kept before the switch are not revisited.

**3. Optional: the vision model.** It uses the same local model as the text pipeline (`qwen3.5:9b` through the
`ollama-proxy`, compose profile `llm`, `SENTINEL_REGIONAL_LLM_URL=http://host.docker.internal:11434` in `.env`;
the media worker reads the same variables). Turn the LLM on in the settings, then "Describe images with the
vision model" (confirmed, audited). It never sees an image with personal data or one whose OCR failed, and sees
Telegram images only while "Telegram content to the LLM" is allowed with a legal reference. Each call counts
against the daily call cap.

**4. Kubernetes.** Build and push the image (`docker build --target media-worker -t <registry>/sentinelcti/media-worker:<tag> backend`),
pin it in the overlay (`images:` `registry.example.com/sentinelcti/media-worker`), regenerate the egress allowlist
(`python -m app.cli egress-allowlist` now adds `cdn1.telesco.pe` … `cdn5.telesco.pe` while analysis is on and a
`telegram_web` source is enabled), then `kubectl -n sentinelcti scale deployment/media-worker --replicas=1` and
switch analysis on as in step 2. The PVC `sentinel-media` is ReadWriteOnce (one replica).

**5. Check.** Regional → Items: an item with analysed images has an "Images (n)" button; it lists, per image, the
kind, size, status and reason code, the masked OCR text, the vision summary with the domains, organisations and
actors it saw, and a "personal data" flag (the OCR text of such an image is shown to reviewers only). The incident
page shows the same rows under each report. Nothing links to or shows an image.

**Turning it off.** Switch "Analyse attached images" off: no new URLs are kept, and URLs still waiting are dropped
within 15 minutes. Files already in quarantine are deleted by their deadline (7 days at most) while the media worker
runs; to delete them at once, stop and remove its container (`docker compose --profile media rm -sf media-worker`;
`down` would stop the whole stack) and remove the `media` volume (`docker volume ls | grep media`, then
`docker volume rm <name>`). Derived rows stay for 180 days.

**Reason codes** (`note`, shown in the UI): refused by the decoder (`rejected`): `decode_decompression_bomb`,
`decode_too_many_pixels`, `decode_unidentified`, `decode_corrupt`, `decode_memory`, `decode_timeout`,
`decode_cpu_limit`, `decode_killed`; `failed`: `ocr_timeout`, `ocr_unavailable`, `ocr_failed`, `original_missing`,
`file_expired`, `stale`; personal data: `mrz`, `id_document`, `people_list`; vision not used: `llm_disabled`,
`telegram_gate`, `llm_not_configured`, `llm_unreachable`, `llm_model_missing`, `llm_cap_reached`, `llm_busy`,
`vision_input_failed`, `vision_input_too_large`, or an error or validation code of the call.

**Tests**

- Unit: `tests/unit/test_regional_media.py` (URL and host rules, file checks with generated JPEG/PNG/WebP, wrong
  magic, polyglots and trailing data, EXIF GPS and PNG text/ICC stripped, decompression bombs from a crafted PNG
  header, the wall-clock, CPU and address-space limits, the minimal child environment, the detector, OCR masking,
  vision post-validation and the `images` request, Telegram/RSS/Atom/`og:image` references). Every test image is
  generated in code (`tests/helpers/media_images.py`); no third-party image is used.
- `tests/unit/test_regional_media_ocr.py` (marker `ocr`): real Tesseract on a generated screenshot through the
  sandbox, and the OCR timeout; skipped without Tesseract and the seven packs, run by the CI job `backend-ocr`
  with `SENTINEL_REQUIRE_OCR=1`, where a missing binary or pack fails instead of skipping. The same image read
  in a Debian trixie container with the seven packs gives "HACKED BY EXAMPLE TEAM / contact admin@example.com".
- `tests/unit/test_regional_media_live.py` (marker `live`, deselected by default): one call to the local model
  with a generated image: `uv run pytest tests/unit/test_regional_media_live.py -m live -p no:cacheprovider`.
  On 2026-12-02 `qwen3.5:9b` answered in 36 s (cold) with `image_kind` `defacement`, the domain
  `portal.example.uz`, the actor "EXAMPLE TEAM" and an Uzbek (Latin) description; nothing was dropped by the
  post-validation.
- Integration: `tests/integration/test_regional_media.py` (off by default end to end, intake pinned to hosts,
  redirects, the 5 MB stream cut, dedupe and linking, sanitize/OCR/mask, a bomb leaves no file, OCR failure, the
  personal-data path with no LLM call, every vision gate including the Telegram gate and the daily cap, purges and
  the strict file deadline, the review cap on publication, API fields and reviewer-only OCR text, the audited
  switch), `test_migrations.py` (0006 up and down), `test_route_permissions.py`, `test_regional_egress.py`.
- Frontend: `src/app/regional/media.test.tsx` and the Stage 5 case in `mock/server.test.mjs`.

## Step 18: Module 8, Stage 6: onion listings

Branch `feat/regional-6-darkweb`, built on `main` at `3d29254` (Stages 1-5 merged); now merged too. No migration:
the `onion` connector, the `onion_site` source type and the `darkweb_watch` check type exist since migration 0002.

**Goal.** Read the listing pages of ransomware leak sites that exist only as onion services, as unverified claims
about organisations, the way ransomware.live claims are used. The owner's rules hold everywhere:

- the owner enters every onion address personally; nothing in the platform searches for, guesses, seeds or proposes
  one (onion candidates are impossible by DB CHECK);
- reading is passive: the configured listing pages only, with no login, CAPTCHA, form, JavaScript, download or link
  following, and no contact with actors;
- everything is off by default: compose profile `darkweb` (Kubernetes replicas 0), sources created disabled with
  `regional:configure` and a `legal_ref`, publication locked to `never`, and onion content never reaches any LLM
  (no setting opens that gate).

**Files** (under `backend/` unless noted)

| Path | Purpose |
|---|---|
| `app/regional/darkweb/client.py` | `OnionClient`: v3 host check before anything, `socks5h` proxy only (`SENTINEL_DARKWEB_PROXY_URL`, `trust_env=False`), the listed paths only, per-host spacing, 200 + `text/html` + 2 MB (also decompressed), no redirects or cookies, errors that never name the site |
| `app/regional/darkweb/check.py`, `../Makefile` | `make darkweb-check`: direct TCP, DNS and a clearnet CONNECT through Tor must all fail |
| `app/regional/darkweb/__init__.py`, `app/feeds/tasks.py`, `app/regional/tasks.py`, `app/workers/celery_app.py` | Queue `darkweb` and `sentinel.darkweb.pull`; the scheduler and manual runs send onion sources there only, once per source until the pull starts; the regional task refuses them |
| `app/regional/connectors/onion.py`, `app/regional/connector_configs.py` | The connector: selector profile, text-only parsing (no link attribute is read), login/CAPTCHA detection, claims with the victim masked and replaced in the text, no URL |
| `app/regional/registry.py`, `app/api/v1/regional.py`, `app/api/v1/feeds.py`, `app/regional/schemas.py` | `onion_site` type, policy lock (409), `darkweb_watch` purpose, `leaksite:<group>` family, ransomware.live overlap warnings, the `onion` incident flag; `PATCH /feeds/{key}` cannot enable an onion source |
| `app/regional/llm/gate.py`, `llm/service.py`, `media/process.py` | `onion_gate`: no model sees onion content or an image linked to it |
| `app/regional/pipeline/process.py`, `pipeline/region.py`, `app/feeds/runner.py`, `app/regional/fetch.py` | The claimed victim counts for the region score; onion runs record `darkweb_watch`; the Redis request slot shared with the web fetcher |
| `app/core/ssrf.py` | `.onion` names are refused before any DNS lookup (RFC 7686) everywhere else in the platform |
| `app/regional/egress.py`, `app/cli.py` | `egress-allowlist` never lists onion hosts and says so in a comment |
| `../deploy/tor/Dockerfile`, `../deploy/tor/torrc` | The tor image: Debian trixie `tor` 0.4.9.15, uid 10050, `SocksPort 0.0.0.0:9050 OnionTrafficOnly`, `SafeSocks 1`, `ClientOnly 1`; no DNS, control, trans, NATD or HTTP tunnel port. Debian security updates are applied on top of the pinned base (`apt-get upgrade`, as in the backend image; added after the Stage 6 merge, when CI's Trivy scan found a fixable HIGH CVE in `libzstd1`) |
| `../docker-compose.yml` | Profile `darkweb`: `tor` (networks `darkweb` + `tor-egress`) and `darkweb-worker` (networks `darkweb` + `data`, no `app`) |
| `../deploy/k8s/` | `tor` and `darkweb-worker` deployments (replicas 0), service accounts, NetworkPolicies (worker → tor:9050 and the data stores, no DNS; tor → public internet), dev and prod overlay patches |
| `../.github/workflows/ci.yml` | The tor image is built and scanned in CI (never started) |
| `frontend/src/app/regional/sources/page.tsx`, `frontend/src/components/regional/IncidentBadges.tsx`, `frontend/src/lib/regional.ts` | Onion registration (admin) with the owner-approval warning, fixed type and locked policy; enable warnings; "Onion" badges; no link for onion items |

**1. Before you start.** The owner approves each onion source and records the legal reference (a lawyer's view on
reading leak sites is still open: BACKLOG RG-06b). The owner types the address in; copy it from nowhere else.

**2. Start Tor and the darkweb worker.**
```bash
docker compose --profile darkweb up -d
docker compose --profile darkweb ps tor darkweb-worker     # the worker is healthy after about 30 s
```
The first run builds `sentinelcti/tor:dev` from `deploy/tor` (Debian trixie `tor`). `make up` does not start
either service. Tor needs some time to bootstrap after a start; onion runs before that may fail
(`OnionUnreachable`). The worker consumes only the `darkweb` queue, runs read-only as uid 10001 without a Vault token,
and sits on the internal networks `darkweb` (with `tor`) and `data`: it has no internet route and no DNS for public
names. Only `tor` reaches the internet, through its own `tor-egress` network.

**3. Check the isolation.** Run this after every start and every network change, before enabling a source:
```bash
make darkweb-check
# PASS  direct TCP to 1.1.1.1:443 fails: blocked (...)
# PASS  DNS for example.com fails: no answer (gaierror)
# PASS  Tor refuses the clearnet host example.com: refused (SOCKS5 reply code ...)
# darkweb-check: OK
```
Any `FAIL` means the worker could reach the internet without Tor (for example Docker older than 26.0 forwards DNS
from internal networks, CVE-2024-29018, or Tor runs without `OnionTrafficOnly`). Stop the profile and fix it first.
The check contacts no onion service.

**4. Register the source** (Regional → Sources → New source, admin; or the API). Choose the connector "onion",
type the address (`http://` + 56 base32 characters + `.onion`; v2 and other hosts are refused) and the legal
reference. The source type is fixed to `onion_site` and the publication policy to "Never (locked)". The source is
created disabled with `list_paths: ["/"]`.
```bash
sc -X POST "$API/api/v1/regional/sources" -d '{"key":"<key>","name":"<name>","connector":"onion",
  "config":{"base_url":"http://<the address the owner typed>.onion","list_paths":["/"]},
  "reliability":"D","source_type":"onion_site","legal_ref":"<legal reference>","country_focus":[]}'
```

**5. Describe the listing page.** Name the group and give the CSS selectors of one listing (the owner reads the
page structure; the platform has no preview and fetches nothing while the source is disabled):
```bash
sc -X PATCH "$API/api/v1/regional/sources/<key>" -d '{"config":{"base_url":"http://<address>.onion",
  "list_paths":["/"],"group":"<group name>","item_selector":"<one listing>","victim_selector":"<victim name>",
  "date_selector":"<date>","summary_selector":"<short text>"}}'
```
`item_selector` and `victim_selector` (or `title_selector`) are required before enabling (409 `config_incomplete`).
Up to 10 `list_paths` (each starts with one `/`); `min_interval_seconds` (default 10) spaces requests to the site;
`max_items` caps one run. Links on the page are never read, so every page to read must be listed.

**6. Enable it** (Sources → Enable). While an enabled ransomware.live source exists, the page shows a warning if it
already reports claims of the same group or if the group is not set (also returned as `warnings` and stored in the
audit log):
enabling proceeds, but do not read a site over Tor that the aggregator already covers; disable the source unless
the aggregator misses its listings. The scheduler then queues a pull on the `darkweb` queue every interval, and
"Run now" (`POST /feeds/{key}/run`) queues the same task. While the worker is stopped, at most one pull per source
waits in the queue (a Redis marker and the task's `expires`, both set to the interval and at least 900 s).

**7. Check.** Regional → Items: onion items carry an "Onion" badge, classifier note "onion gate" and no link; the
title names the group, the victim shows only as the masked `claimed_victim` to reviewers. Incidents with an onion
report carry the badge and are never published. `FeedRun.error` names a listed path by its position only (see
API.md for the error types).

**Kubernetes.** Build and push the image (`docker build -t <registry>/sentinelcti/tor:<tag> deploy/tor`) and pin
it in the overlay (`images:` `sentinelcti-tor`, digest in prod). Then scale tor first, the worker second (the
worker finds tor through the `TOR_SERVICE_HOST`/`TOR_SERVICE_PORT` variables of the Service, which exists from the
apply on), and run the check in the pod:
```bash
kubectl -n sentinelcti scale deployment/tor --replicas=1
kubectl -n sentinelcti rollout status deployment/tor
kubectl -n sentinelcti scale deployment/darkweb-worker --replicas=1
kubectl -n sentinelcti exec deploy/darkweb-worker -- python -m app.regional.darkweb.check
```
The worker has no DNS (`dnsPolicy: None`), so its data-store URLs must not need it: the dev overlay builds them from
service variables; in prod replace the `hostAliases` and the /32 addresses in `overlays/prod/darkweb-patch.yaml`
with the managed PostgreSQL and Redis addresses. The check also proves that the cluster's CNI enforces the
NetworkPolicies. Since Step 19 the `tor` pod has no DNS either: check its log for "Bootstrapped 100%" after the
first scale-up (`kubectl -n sentinelcti logs deploy/tor`).

**Turning it off.** Disable the onion sources, then `docker compose --profile darkweb stop darkweb-worker tor`
(Kubernetes: scale both to 0). A pull already queued expires by itself; stored claims follow the regional retention.

**Tests**

- Unit: `tests/unit/test_regional_darkweb.py` (host, path and proxy rules with no socket; the real httpx stack
  against the local fake SOCKS5 server `tests/helpers/fake_tor.py`: address type 3 with the onion name and
  `getaddrinfo` patched to fail, Tor down with environment proxies set, unreachable services, redirects, error
  statuses, content types, the size cap and a gzip bomb, cookies; the connector's parsing, masking, budget, login
  and CAPTCHA walls; the config rules; the LLM gate; the isolation check). Every address is a fake
  `"a" * 56 + ".onion"`-style name; nothing contacts Tor or an onion service.
- `tests/unit/test_deploy_darkweb.py`: the compose file (profiles, networks, no `app` network, the queue), the torrc
  options, the Dockerfile, and the Kubernetes policies evaluated against the pod labels.
- `tests/unit/test_ssrf.py::test_onion_names_are_refused_without_a_lookup`.
- Integration: `tests/integration/test_regional_darkweb.py` (RBAC, the 409 policy lock, the type rule, the
  `darkweb_watch` purpose, enable warnings and their audit, `/feeds` refusing to enable, the queue routing and the
  one-waiting-pull guard, the task refusals, an end-to-end run through the fake Tor into the pipeline with the LLM
  on and no model call, the API flags), `test_regional_media.py` (an image shared with an onion item never reaches
  the model).
- Frontend: the onion cases in `src/app/regional/regional.test.tsx`, `src/lib/regional.test.ts` and
  `mock/server.test.mjs`.

## Step 19: Module 8, Stage 7: overview, follow-ups and documents

Branch `feat/regional-7-docs`, built on `main` at `9af8e80` (Stages 1-6 merged); now merged too. No migration (the
head stays 0006), no new dependency and no new permission.

**Goal.** Finish Module 8 without opening anything: an overview page, the owner-free follow-ups that earlier stages
left (RG-02e, RG-03c, RG-06c, an import cycle, a lint error), a regional step in the end-to-end smoke, and the
documents and threat model for the module as built. The owner asked for the most conservative option, so no gate,
default or publication policy changed.

**Files** (under `backend/` unless noted)

| Path | Purpose |
|---|---|
| `app/api/v1/regional.py`, `app/regional/schemas.py` | `GET /regional/overview` (`regional:read`): `OverviewOut` with two `OverviewWindowOut` (7 and 30 days) and `PipelineOut` |
| `frontend/src/app/regional/overview/page.tsx`, `frontend/src/components/ui/Display.tsx`, `frontend/src/lib/types.ts` | The overview page; the `Kpi` tile moved from the dashboard into the shared display components |
| `frontend/src/components/layout/nav.ts`, `frontend/src/app/regional/{page,items/page,publications/page,sources/page}.tsx` | "Regional overview" first in the Regional group; nav labels equal page titles; empty states say "yet" without filters and "match" with them |
| `frontend/mock/server.mjs` | `GET /regional/overview`; `feed.source_key` as a string field |
| `app/alerting/conditions.py` | `feed.source_key` is free text instead of an enum of the built-in feed keys (RG-02e) |
| `app/regional/publish/sender.py`, `app/core/events.py`, `app/models/regional.py` | `mark_items_published()` and the `regional.item_published` event (RG-03c) |
| `app/regional/dates.py`, `app/regional/connectors/*.py`, `app/regional/telegram/web.py` | Date helpers moved out of `connectors/common.py` to break the import cycle `telegram/web.py` → `connectors/common.py` → `connectors/__init__.py` → `telegram_web.py` → `telegram/web.py` |
| `migrations/versions/20261204_0003_regional_ingest.py` | One comment in ASCII ("Azerbaijani qarsi", ruff RUF003); no SQL changed |
| `../deploy/k8s/base/tor.yaml`, `../deploy/k8s/base/networkpolicies.yaml` | The `tor` pod without DNS (RG-06c) |
| `../scripts/e2e_login.py` | Step 6 of `make e2e`: the Module 8 pages and read API |
| `docs/`, `../deploy/README.md`, `../README.md` | ARCHITECTURE (§1, §2, §3.1f, §3.1g, §4.5, §6), THREAT_MODEL (AC-13 to AC-20, TM-28 to TM-33), DPIA (§8.2 rewritten, DA-12 closed, DA-13 to DA-15), LIA Part D, BACKLOG (Phase 5, RG statuses, RG-14 to RG-16), API, DATA_MODEL, this guide, the Module 8 operations in deploy/README |

**How it works**

- *Overview.* `GET /regional/overview` counts the incidents whose `last_seen_at` falls in the last 7 and 30 days,
  as the incident feed does by default (incidents reviewed as irrelevant are left out): `total`, `by_country`
  (every country, zero-filled), `without_country` (global incidents), `by_category` and `by_severity`. `pipeline`
  repeats the stored switches: `llm_enabled`, `media_enabled`, `vision_enabled`, `publishing_enabled`, and the
  numbers of enabled Telegram (`telegram_web`, `telegram_mtproto`) and onion sources. These are settings, not
  worker health: the API cannot see whether a compose profile runs. The page (Regional → Regional overview) shows
  four tiles (incidents in 7 and in 30 days, enabled sources, sources that need attention), the three breakdowns
  side by side for 7 and 30 days, the pipeline card (on/off per switch; "Open regional settings" only for
  `regional:configure`) and source health from `GET /regional/sources` (counts per status and the failing sources
  or missing keys). Every regional page now has the same empty-state rule: "No incidents yet" before anything
  exists, "No incidents match" when filters hide everything.
- *Alert rules on regional sources (RG-02e).* `feed.failed` comes from every source run, regional ones included,
  but `feed.source_key` was an enum of the built-in intel feeds, so a rule could not name a regional source. It is
  now a string field: `eq`, `ne`, `in`, `not_in`, `starts_with`, `contains` and `exists`, compared
  case-insensitively. The enum operators are a subset of the string operators, so every stored rule stays valid.
- *Item status (RG-03c).* When the sender marks a `post` or an `update` `sent`, `mark_items_published()` sets the
  incident's `relevant` items to `published` and emits `regional.item_published` per item (ids only: item,
  incident, publication). It runs in a savepoint after the send: a failure there is logged and leaves the
  publication `sent` (no second send) and the items `relevant`. Items in review and digest lines are never marked.
  The publication policy treats `published` items like relevant ones, so nothing else changes.
- *Import cycle.* Importing `app.regional.telegram.web` first used to fail (a partly initialised module). The date
  helpers now live in the leaf module `app/regional/dates.py`, and `tests/unit/test_regional_imports.py` imports
  every `app.regional.*` module alone in a fresh interpreter.
- *Tor without DNS (RG-06c).* The `tor` pod gets the `sentinelcti.io/no-dns: "true"` label (out of `allow-dns`)
  and `dnsPolicy: None` with nameserver 127.0.0.1, like the darkweb worker. Tor's directory authorities and
  fallback directories are compiled in as IP addresses (torrc(5) of the packaged 0.4.9.15) and the torrc names no
  host, so bootstrapping needs no lookup. This was checked against the manual, not observed (Tor was not
  started): the first start must show "Bootstrapped 100%" ([checklist](#module-8-operator-checklist), step 6).
- *End-to-end smoke.* `make e2e` (Step 12) gained a step 6, before logout, that runs only against a started stack:
  as the analyst, `GET` on every static regional API path answers 200 (`overview` with windows 7 and 30,
  `incidents`, `items`, `review`, `publications`, `sources`, `candidates`, `dictionary`, `settings`); the stored
  switches are printed for information; the admin-only `llm/status` and `telegram/status` answer 403; and unless
  `E2E_WEB=0`, every regional page and the newest incident's page answer 200. It switches nothing on, runs no
  source and contacts no third party. `E2E_REGIONAL=0` skips it. It was written and tested for parity, not run.

**Tests**

- `tests/integration/test_regional_overview.py` (the windows, zero-filled maps, the irrelevant filter, the switches
  off by default and following the settings and enabled sources, 403 for `service_reader`);
  `tests/integration/test_route_permissions.py::test_regional_stage_7_routes_use_the_documented_permissions`.
- RG-02e: `tests/unit/test_alerting_conditions.py` (free text, the old enum operators still valid, regional and
  built-in keys both match), `tests/integration/test_alerting_rules_api.py` (schema, a rule on regional keys),
  `tests/integration/test_alerting_engine.py` (the rule fires only for its source).
- RG-03c: five tests in `tests/integration/test_regional_publish.py` (relevant items only, ids-only events, once;
  nothing before the send; an update publishes late items; a digest marks nothing; a failing event leaves the row
  `sent`).
- `tests/unit/test_regional_imports.py`, `tests/unit/test_e2e_regional.py` (the e2e lists equal the frontend's
  static regional pages and the API's regional GET routes and permissions), `tests/unit/test_deploy_darkweb.py`
  (the torrc names no host; the tor pod has no DNS; every other pod keeps it).
- Frontend: `src/app/regional/overview.test.tsx` (7 tests), the empty states in `regional.test.tsx` and
  `publish.test.tsx`, and `mock/server.test.mjs` (the overview route; free-text `feed.source_key`).

**Try it** (with the dev stack from Step 12)

```bash
sc "$API/api/v1/regional/overview" | jq '{windows: [.windows[] | {days, total, by_country}], pipeline}'
# a rule that fires when one of two regional sources fails twice in a row (rules:write)
sc -X POST "$API/api/v1/rules" -d '{"name":"Regional sources failing","event_type":"feed.failed",
  "conditions":{"all":[{"field":"feed.source_key","op":"in","value":["<source key>","<source key>"]},
  {"field":"feed.consecutive_failures","op":"gte","value":2}]}}'
make e2e                      # step 6 checks Module 8 (E2E_REGIONAL=0 skips it)
make k8s-validate             # the tor pod without DNS renders and validates
```

**After the merge.** Two fixes followed on `main`. The tor image applies Debian security updates on top of its pinned
base, because CI's Trivy scan found a fixable HIGH CVE in `libzstd1` on the Stage 6 merge. And `load-secrets`,
`telegram-login` and `telegram-logout` handle a secret that can no longer be decrypted, which is what a restart of
the dev Vault leaves behind (above, Step 12): `load-secrets` used to crash on it, so `make up` could not store the
`.env` keys again. Tests: `tests/integration/test_cli_secrets.py`, `test_regional_publish_cli.py`,
`test_regional_telegram.py`.

## Step 20: Web UI overhaul

Branch `feat/ui-overhaul`, built on `main` at `9914aeb`. Frontend only: no backend change, no migration, no new
permission. One new dependency, `lucide-react` 1.87.0 (ISC), for icons.

**Goal.** One design system instead of per-page styling: dark and light themes, one severity and status scale that
never relies on colour alone, a shell with grouped navigation, breadcrumbs, a command palette and an account menu, a
dashboard that leads with what needs attention, and tables that sort, page and change density the same way
everywhere. The audit, the tokens, the accessibility results and every decision are in `docs/UI_DESIGN.md`;
before and after screenshots are in `docs/screenshots/ui/`.

![Dashboard, dark theme](screenshots/ui/after/dashboard-dark-1366.png)

![Alerts, light theme](screenshots/ui/after/alerts-light-1366.png)

**Files** (under `frontend/src/`)

| Path | Purpose |
|---|---|
| `app/globals.css` | Design tokens with `light-dark()`: surfaces, lines, text, accent, status tones, severity, chart colours, shadows; density and sidebar variables; focus ring; reduced motion |
| `lib/prefs.ts`, `lib/usePrefs.tsx`, `app/layout.tsx`, `app/providers.tsx` | Theme, row density and sidebar mode in first-party cookies; the server reads them and stamps `<html data-theme data-density data-nav>`, so there is no inline script |
| `lib/severity.ts`, `components/ui/Badge.tsx` | Severity style (token, shape, label) and the status kinds (tone, icon) behind `SeverityBadge` and `StatusBadge` |
| `components/layout/AppShell.tsx`, `components/layout/nav.ts` | Sidebar groups with icons, rail mode, breadcrumbs, header, skip link, tab titles, global shortcuts |
| `components/shell/CommandPalette.tsx`, `components/shell/UserMenu.tsx` | `Ctrl K` palette (pages, list search, CVE jump, preferences); account menu (session time, theme, density, log out) |
| `components/ui/Table.tsx` | `useSort`, `SortHead`, `TableToolbar`, `DensityToggle`, `TableFooter` |
| `components/ui/{Button,Display,Form,Overlay,States}.tsx` | Buttons, cards and counters, fields with linked validation messages, drawer, modal, confirmation, toasts, skeleton, empty and error states |
| `components/charts/StackedBars.tsx`, `components/charts/Sparkline.tsx` | The one Recharts theme (bars and areas) with a hidden data table; sparkline and trend delta |
| `app/page.tsx` | Dashboard: counters with trends, Needs attention, feed health, KEV, regional incidents, charts |
| `app/**/page.tsx` | Every list page moved to the table kit; filters with "Clear filters"; empty states with a next step |
| `app/icon.svg` | App icon |

**How it works**

- Colours are semantic tokens declared once; `:root { color-scheme: light dark }` follows the operating system and
  `<html data-theme>` pins a manual choice. Components use `bg-panel`, `text-muted`, `text-sev-high`…, never a
  palette colour, so both themes come from one set of classes.
- Preferences are one word per cookie. `parsePrefs` accepts only the listed words, so a forged cookie cannot reach
  the markup. The CSP and the middleware are unchanged.
- Sorting is done in the browser on the rows already loaded (the API pages by cursor and has no sort parameter):
  ascending, descending, then back to the server's order, with empty values last.
- The command palette lists only the pages the role may open. Free text opens a list with `?q=` filled in; alerts,
  IOCs, vulnerabilities and regional incidents read it.
- Each dashboard block loads on its own and is skipped when the role lacks its permission.

**Key code**

`frontend/src/lib/prefs.ts`, `parsePrefs()`:

```ts
/** Preferences from cookie values; anything unknown falls back to the default (cookies are user-controlled). */
export function parsePrefs(get: (name: string) => string | undefined): Prefs {
  return {
    theme: oneOf(THEMES, get(PREF_COOKIES.theme), DEFAULT_PREFS.theme),
    density: oneOf(DENSITIES, get(PREF_COOKIES.density), DEFAULT_PREFS.density),
    nav: oneOf(NAV_MODES, get(PREF_COOKIES.nav), DEFAULT_PREFS.nav),
  };
}
```

**Tests.** 245 vitest tests in 25 files (181 in 20 before): preferences, table sorting and paging, density, the
command palette, account menu, breadcrumbs, sidebar rail, shortcuts, severity shapes and status icons, states,
confirmation, toasts, field validation and the dashboard. An axe-core sweep (WCAG 2.1 A and AA) of every page in
both themes reports no violations. `next build` route sizes before and after are in `docs/UI_DESIGN.md` §11.

**Try it**

```bash
cd frontend && npm ci
npm run mock                         # terminal 1
npm run dev:mock                     # terminal 2, then open http://localhost:3100
# Ctrl K opens the command palette; the sun/moon button switches the theme; the rows button above a table
# switches density; click a column header to sort.
npm run lint && npm run typecheck && npm test && npm run build
```

## Module 8 operator checklist

Everything in Module 8 that collects, analyses or discloses is **off** after installation, and stays off until
someone does the step below. Work in this order. Each step names the page or command, its default, and who may do
it; Regional → Regional overview shows the stored switches. Some steps wait for a lawyer's answer or the owner's
consent (BACKLOG RG-02c, RG-06b, RG-10, RG-14, RG-15, RG-16); the platform runs without any of them.

1. **Approve and enable sources.** Default: no source is enabled; candidates and new sources start disabled.
   - Regional → Regional sources (admin, `regional:configure`): approve a candidate with a legal reference, or
     add a source; an `html` source needs its selector profile first; then Enable. API:
     `sc -X POST "$API/api/v1/regional/candidates/<candidate id>/approve" -d '{"legal_ref":"<legal reference>"}'`
     and `sc -X POST "$API/api/v1/regional/sources/<key>/enable"`.
   - Production: after every enable or edit, `python -m app.cli egress-allowlist` and put the hosts on the
     egress proxy's allowlist.
   - Check: `sc -X POST "$API/api/v1/feeds/<key>/run"`, then Regional → Regional items and the overview's source
     health.
2. **Local LLM.** Default: off (`regional_settings.llm.enabled` false, `SENTINEL_REGIONAL_LLM_URL` empty, profile
   `llm` not started); "Telegram content to the LLM" off.
   - Read docs/REGIONAL_LLM_EVAL.md and THREAT_MODEL AC-14 / TM-29 first.
   - On the host: `ollama pull qwen3.5:9b` (once, by the host's operator); in `.env`:
     `SENTINEL_REGIONAL_LLM_URL=http://host.docker.internal:11434`; then `docker compose --profile llm up -d`.
   - Check: `sc "$API/api/v1/regional/llm/status"` shows configured, reachable and the model present.
   - Switch: Regional → Regional settings → LLM enabled (admin, audited). Leave "Telegram content to the LLM" off
     until RG-10 is answered; it needs a legal reference anyway.
3. **Image analysis.** Default: off twice (`media.enabled` and `media.vision_enabled` false; the `media-worker`
   not started; Kubernetes replicas 0).
   - `docker compose --profile media up -d`. Kubernetes: build and pin the image, then
     `kubectl -n sentinelcti scale deployment/media-worker --replicas=1`.
   - Switch: Regional → Regional settings → Image analysis → "Analyse attached images" (admin, confirmed,
     audited). Production: regenerate the egress allowlist (it adds the Telegram CDN while analysis is on).
   - "Describe images with the vision model" (needs step 2) stays off until the DPO's view (DPIA DA-15, BACKLOG
     RG-05c); the first run on real images is RG-05b (owner consent).
4. **Publishing.** Default: off (`publishing.enabled` false; no feed channel; `publishing.auto_llm_summary`
   false).
   - First: the lawyer's answers for publishing (RG-15), the Uzbek wording review (RG-03a) and a correction
     procedure (RG-14).
   - Bot: BotFather → `/newbot`. Channel: add the bot as administrator with only "Post messages" (Step 16).
   - In `.env`: `TELEGRAM_BOT_TOKEN=<token>` and `TELEGRAM_CHANNEL_ID=@<channel>` (or `-100<digits>`); then
     `make load-secrets` creates the **disabled** channel "Telegram regional feed".
   - Channels → "Telegram regional feed" → Edit → Enabled (the bot is checked on save). Production: regenerate
     the egress allowlist (`api.telegram.org`).
   - Smoke, with the owner's consent only: `make regional-smoke CONFIRM=yes` sends one test post (RG-03b).
   - Switch: Regional → Regional settings → Publishing to Telegram → Turn publishing on (admin, audited). Leave
     "Use LLM summaries in automatic posts" off. Then watch Regional → Publication review and Publications.
5. **Telegram reading.** Default: no Telegram source, no API credentials, no session.
   - Web preview, no account: Regional sources → New source → connector `telegram_web`, the channel username, a
     legal reference; enable; production: regenerate the egress allowlist (`t.me`). Compare the first run with the
     channel page (RG-13).
   - Reader account (MTProto, optional): a separate account on an organisation SIM; `api_id` and `api_hash` from
     https://my.telegram.org; in `.env`: `TELEGRAM_API_ID=<api_id>` and `TELEGRAM_API_HASH=<api_hash>`;
     `make load-secrets`; `make telegram-login` on the host (interactive; the owner types the number, the code and
     the 2FA password); Regional settings → Telegram reader shows the state; then add and enable a
     `telegram_mtproto` source (Step 15). In Kubernetes MTProto cannot pass the egress proxy: use `telegram_web`
     there until RG-12.
   - Dev stack: the session does not survive a restart of the stack (the dev Vault forgets its keys): run
     `make telegram-login` again after `make up`, and end the old session in a Telegram app (Settings → Devices).
   - Log out: `make telegram-logout` when the reader is no longer needed or a leak is suspected; then end the
     session in a Telegram app (Settings → Devices).
6. **Onion listings.** Default: no onion source; profile `darkweb` not started; Kubernetes `tor` and
   `darkweb-worker` at replicas 0.
   - First: the lawyer's view on reading leak sites (RG-06b). Addresses: only the ones the owner types in; never
     searched for, guessed or proposed.
   - `docker compose --profile darkweb up -d`; wait for `docker compose --profile darkweb logs tor | grep
     "Bootstrapped 100%"`; then `make darkweb-check` (three PASS) after every start and network change.
   - Regional sources → New source → connector "onion" (the address, a legal reference; policy locked to Never),
     then its group and selector profile, then Enable (heed the ransomware.live overlap warning; Step 18).
   - Kubernetes: build and pin the tor image; `kubectl -n sentinelcti scale deployment/tor --replicas=1`;
     `kubectl -n sentinelcti logs deploy/tor | grep "Bootstrapped 100%"` (the pod has no DNS: if it never
     bootstraps, see THREAT_MODEL AC-18); then `kubectl -n sentinelcti scale deployment/darkweb-worker
     --replicas=1` and `kubectl -n sentinelcti exec deploy/darkweb-worker -- python -m app.regional.darkweb.check`.
7. **ransomware.live key.** Default: no key; a `ransomwarelive` source without it shows `missing_key`.
   - Admin → Integrations → ransomware.live, or
     `sc -X PUT "$API/api/v1/integrations/ransomwarelive" -d '{"kind":"ransomwarelive","secret":"<key>","enabled":true}'`
     (never in `.env`). Then approve and enable the ransomware.live source as in step 1. Its claims stay internal
     (publication locked to Never) until RG-02c is answered.

To switch something off again, reverse its step: disable the source or the switch (audited), `make
telegram-logout`, or stop the profile (`docker compose --profile <name> stop ...`; Kubernetes: scale to 0).

## Coming next

Nothing is left in the MVP build: every work stream in the build plan has merged and has a step above. Module 8 is
complete in code with Step 19; what it still needs is the owner's and the lawyer's, listed in BACKLOG RG-02a to
RG-16 (each with an acceptance line) and switched on through the
[Module 8 operator checklist](#module-8-operator-checklist). The follow-up backlog lives in the Step 10 documents:

- `docs/THREAT_MODEL.md` §10 "Open items": close the High risks TM-01, TM-04, TM-19 and TM-20 before production;
  reconcile the HIBP-verified domains with `assets` (TM-01); decide the TLP policy (TM-08, TM-09); agree the SIEM
  destination and Object Lock bucket for audit anchors (TM-05); re-run the model now that feat/web and feat/deploy
  have merged (§5.1, §5.7, §8); review at every new module or integration and at least every six months; for
  Module 8, close TM-28 (High) before publishing is switched on and run the owner's live checks (item 7).
- `docs/DPIA.md` §9 "Actions": DA-01 to DA-15. Eight are due before go-live (DA-01 to DA-06, DA-09, DA-11), three in
  the next release (DA-07, DA-08, DA-10); DA-12 (Module 8) is closed as a documented analysis and awaits the DPO's
  sign-off; DA-13 before Modules 5 and 6 are built; DA-14 and DA-15 before the Module 8 features they gate are
  switched on.

## Appendix A: Domain events

Outbox events (`app.core.events.emit`, dispatched by `sentinel.events.dispatch` every 5 s). Payloads are in
`docs/API.md` under "Domain events".

| Event | Producer | Consumers |
|---|---|---|
| `ioc.created` | intel: `app/intel/sink.py` | intel `index_ioc` (OpenSearch); alerting engine |
| `ioc.updated` | intel: sink, decay, allowlist, `/iocs` edits | intel `index_ioc` only |
| `ioc.asset_match` | intel: sink | alerting engine |
| `vuln.created` | vulns: `app/vulns/sink.py` | alerting engine |
| `vuln.kev_added` | vulns: sink (KEV listings from the last 14 days) | alerting engine; regional `kev_global_critical` |
| `vuln.asset_match` | vulns: `app/vulns/matching.py` | alerting engine |
| `exposure.detected` | exposure: `app/exposure/service.py` | alerting engine |
| `feed.failed` | feeds: `app/feeds/runner.py` | alerting engine |
| `regional.item_created` | regional: `app/regional/sink.py` (ids, source key and status only) | none (processing is driven by `sentinel.regional.pull`) |
| `regional.item_published` | regional: `app/regional/publish/sender.py` (item, incident and publication ids only) after a post or update is sent | none yet |
| `regional.asset_match` | regional: `app/regional/pipeline/process.py` | alerting engine |

Realtime messages (Redis pub/sub `sentinel:events`, `publish_realtime`, served by `GET /api/v1/stream`):

| Message | Published by | Data |
|---|---|---|
| `alert.created`, `alert.updated` | `app/alerting/engine.py`, `app/alerting/lifecycle.py` (after commit) | `AlertSummary` |
| `feed.run_finished` | `app/feeds/runner.py` | `{source_key, status, created, updated}` |
| `exposure.detected` | `app/exposure/service.py` (after commit) | `{id, severity}` |

## Appendix B: Celery tasks and beat schedule

| Task | Queue | Schedule (UTC) | Module |
|---|---|---|---|
| `sentinel.events.dispatch` | alerts | every 5 s | `app/workers/tasks.py` |
| `sentinel.maintenance.retention_purge` | maintenance | daily 02:15 | `app/workers/tasks.py` |
| `sentinel.maintenance.audit_anchor` | maintenance | daily 00:05 | `app/workers/tasks.py` |
| `sentinel.feeds.schedule` | feeds | every 60 s | `app/feeds/tasks.py` |
| `sentinel.feeds.pull` | feeds | enqueued by the scheduler and `POST /feeds/{key}/run` | `app/feeds/tasks.py` |
| `sentinel.feeds.nvd_backfill_kev` | feeds | every 15 min | `app/vulns/tasks.py` |
| `sentinel.feeds.vuln_rematch` | feeds | daily 03:30 | `app/vulns/tasks.py` |
| `sentinel.feeds.attack_sync` | feeds | Sunday 04:15 | `app/vulns/tasks.py` |
| `sentinel.maintenance.ioc_decay` | maintenance | daily 03:30 | `app/intel/tasks.py` |
| `sentinel.feeds.ioc_reindex` | feeds | Sunday 04:30 | `app/intel/tasks.py` |
| `sentinel.exposure.sync_breaches` | feeds | daily 04:10 | `app/exposure/tasks.py` |
| `sentinel.exposure.check_domains` | feeds | daily 04:40 | `app/exposure/tasks.py` |
| `sentinel.exposure.check_domain` | feeds | enqueued by `POST /exposures/check` | `app/exposure/tasks.py` |
| `sentinel.exposure.expire_accepted_risk` | feeds | daily 00:20 | `app/exposure/tasks.py` |
| `sentinel.notify.sweep` | notify | every 30 s | `app/outputs/tasks.py` |
| `sentinel.notify.deliver` | notify | enqueued per notification | `app/outputs/tasks.py` |
| `sentinel.reports.schedule` | reports | every 60 s | `app/reports/tasks.py` |
| `sentinel.reports.generate` | reports | enqueued by `POST /reports/generate` and the schedule | `app/reports/tasks.py` |
| `sentinel.feeds.nvd_lookup_cves` | feeds | enqueued by the regional pipeline for unknown CVE ids (each at most once a day) | `app/vulns/tasks.py` |
| `sentinel.regional.pull` | regional | enqueued by the scheduler and `POST /feeds/{key}/run` for regional sources except `onion` | `app/regional/tasks.py` |
| `sentinel.darkweb.pull` | darkweb | enqueued by the scheduler and `POST /feeds/{key}/run` for `onion` sources, at most one waiting per source (Redis marker, Celery `expires`); only the darkweb worker consumes it | `app/regional/tasks.py` |
| `sentinel.regional.process` | regional | enqueued per run in chunks of 20 items | `app/regional/tasks.py` |
| `sentinel.regional.process_pending` | regional | every 5 min (items still `new` after 10 min) | `app/regional/tasks.py` |
| `sentinel.regional.refresh_ip_country` | regional | not scheduled; started by hand, and only runs with `SENTINEL_REGIONAL_IPCOUNTRY_ENABLED=true` | `app/regional/tasks.py` |
| `sentinel.regional.publish_due` | regional | every 60 s (decide, plan and send Telegram posts; nothing while publishing is off) | `app/regional/tasks.py` |
| `sentinel.regional.digest` | regional | every 60 s (sends the daily digest once per local date after `digest.time`) | `app/regional/tasks.py` |
| `sentinel.regional.media_tick` | regional | every 15 min (queues the media purge while image analysis is on or a file is left; drops waiting image URLs while it is off) | `app/regional/media/tasks.py` |
| `sentinel.media.intake` | media | enqueued by the regional pipeline for kept items with image URLs | `app/regional/media/tasks.py` |
| `sentinel.media.process` | media | enqueued per new image by the intake (and again by the purge for lost tasks) | `app/regional/media/tasks.py` |
| `sentinel.media.purge` | media | enqueued by `sentinel.regional.media_tick` | `app/regional/media/tasks.py` |

## Appendix C: Roles and permissions

The matrix is `PERMISSIONS` in `backend/app/security/rbac.py` (40 permissions); the UI and the mock mirror it.

| Role | Count | Summary |
|---|---|---|
| `admin` | 40 | Everything |
| `analyst` | 27 | Everything except the 13 admin-only permissions below |
| `viewer` | 11 | Read only: `iocs:read`, `vulns:read`, `feeds:read`, `attack:read`, `assets:read`, `exposures:read`, `alerts:read`, `rules:read`, `reports:read`, `dashboard:read`, `regional:read` |
| `service_reader` | 3 | Machine clients: `iocs:read`, `iocs:export`, `alerts:read` |

Admin-only: `feeds:configure`, `assets:write`, `integrations:read`, `integrations:write`,
`exposures:read_sensitive`, `exposures:reset_bulk`, `exposures:accept_risk`, `channels:write`, `audit:read`,
`audit:verify`, `privacy:read`, `retention:write`, `regional:configure`.

Module 8 (Step 13): `regional:read` (admin, analyst, viewer), `regional:review` and `regional:dictionary` (admin,
analyst), `regional:configure` (admin).
