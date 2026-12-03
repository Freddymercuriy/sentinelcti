# SentinelCTI

Cyber threat intelligence and security monitoring for a SOC defending its own organization and its own customers.

Status (2026-12-02): MVP built: modules 1 (threat feeds and vulnerabilities), 2 (breach exposure) and 7 (alerting, notifications, reports), the web UI, the compose dev stack, Kubernetes manifests and CI. 1,512 backend and 102 frontend tests pass; `make up` + `make e2e` (OIDC + TOTP login, RBAC, Vault Transit) pass locally. Live Slack, HIBP, OTX, abuse.ch and MISP need your own keys. Modules 3–6 are planned (docs/BACKLOG.md).

Module 8 (Central Asia threat feed): all seven stages are built and merged into `main`. Everything that collects, analyses or discloses is **off by default**; the Module 8 operator checklist in docs/STEP_BY_STEP.md switches it on, in order. Stage 1: one connector type serving many feed sources, PII masking before storage (`app/core/redact.py`), the admin-approved source registry with 29 verified candidates, the region dictionary and matcher, masked item storage, module settings, the `/regional` API and UI pages. Stage 2 (branch `feat/regional-2-ingest`): `rss`, `html`, `gdelt` and `ransomwarelive` collectors behind a host-pinned fetch policy, the region filter, rules classification refined by a local LLM (Ollama `qwen3.5:9b` on the host, through the allowlisting `ollama-proxy`, compose profile `llm`), incidents clustered by URL, victim, shared CVE/IOC and SimHash with noisy-OR confidence over independent sources, `regional.asset_match` alerts, global-critical incidents from CISA KEV, the incident feed and review UI, and `python -m app.cli egress-allowlist`. Live LLM evaluation: docs/REGIONAL_LLM_EVAL.md. On the Stage 4 branch, 2,033 backend and 145 frontend tests pass. Stage 4 (branch `feat/regional-4-telegram`): reading public Telegram channels, by default through the web preview `t.me/s/<username>` (`telegram_web`, no account) and optionally through a separate reader account (`telegram_mtproto`, Telethon behind a read-only request allowlist, no joins, `make telegram-login`/`make telegram-logout`); only the message id, date, masked text, link and attachment hashes are kept, and Telegram content reaches no LLM unless an admin allows it with a legal reference. Stage 3 (branch `feat/regional-3-publish`): publishing incidents to the organisation's Telegram channel through a bot (high/critical at once, the rest in a daily digest at 09:00 Asia/Tashkent), **off by default**, with a publication policy (source reliability × claim × independent sources; Telegram-sourced incidents only after an analyst's approval, ransomware.live never), a review queue, a publication log and sector + country instead of the victim's name unless the evidence allows naming it. Setup: docs/STEP_BY_STEP.md Step 16 (`make load-secrets`, then `make regional-smoke CONFIRM=yes` only with the owner's consent). On the Stage 3 branch, 2,171 backend and 155 frontend tests pass. Stage 5 (branch `feat/regional-5-media`): image analysis, **off by default** (an admin switch plus the opt-in `media-worker`, `docker compose --profile media up -d`): photos of kept reports (Telegram web preview, RSS enclosures, an article's `og:image`) are fetched into a 7-day quarantine, decoded in an rlimited sandbox into a metadata-free PNG, read with Tesseract in seven languages and masked; identity documents and lists of people are deleted at once, sent to review and kept from every LLM; an optional second switch lets the local vision model describe clean images. The UI shows only derived fields, never an image. Setup: docs/STEP_BY_STEP.md Step 17. On the Stage 5 branch, 2,279 backend and 161 frontend tests pass. Stage 6 (branch `feat/regional-6-darkweb`): onion leak-site listings, **off by default** (compose profile `darkweb`, `docker compose --profile darkweb up -d`, then `make darkweb-check`): a `tor` container (Debian trixie, `OnionTrafficOnly`, no DNS or control port) and a `darkweb-worker` whose only way out is Tor (internal networks only; in Kubernetes no DNS and policies to tor and the data stores only). The owner types each onion address in; only the configured listing pages are read (no login, forms, CAPTCHA, JavaScript, downloads or links), names are resolved inside Tor and there is no clearnet fallback; claims are stored masked, never published and never sent to any LLM. Setup: docs/STEP_BY_STEP.md Step 18. On the Stage 6 branch, 2,391 backend and 166 frontend tests pass. Stage 7 (branch `feat/regional-7-docs`): the Regional overview page (`/regional/overview`: incidents per country, category and severity for 7 and 30 days, source health, the pipeline switches), consistent regional navigation and empty states, `feed.failed` alert rules that can name regional sources, items marked `published` when their incident is posted, the tor pod without DNS in Kubernetes, a Module 8 step in `make e2e`, an import-cycle fix, and the documents: threat model AC-13–AC-20, DPIA §8.2 (with the open lawyer questions per country), LIA Part D, BACKLOG acceptance lines for every open owner and legal item, and the Module 8 operations in deploy/README.md. On the Stage 7 branch, 2,416 backend and 177 frontend tests pass.

Web UI (2026-12-04): redesigned as one design system with dark and light themes, a command palette (`Ctrl K`), sortable tables with a density toggle, and a dashboard that leads with what needs attention. 245 frontend tests pass. See [docs/UI_DESIGN.md](docs/UI_DESIGN.md).

![SentinelCTI dashboard, dark theme](docs/screenshots/ui/after/dashboard-dark-1920.png)

## Documents
| File | Contents |
|---|---|
| [docs/architecture.html](docs/architecture.html) | Architecture diagram (open in a browser) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, flows, security architecture, scoring models, decisions |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | ERD, tables, constraints, data classification, retention |
| [docs/BACKLOG.md](docs/BACKLOG.md) | Phased MVP backlog with acceptance criteria |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | STRIDE, abuse cases, risk register TM-01…, OWASP ASVS L2 mapping, open items |
| [docs/DPIA.md](docs/DPIA.md) | GDPR Art. 35 data protection impact assessment |
| [docs/LIA.md](docs/LIA.md) | Legitimate interests assessment LIA-SENTINEL-001 |
| [docs/STEP_BY_STEP.md](docs/STEP_BY_STEP.md) | Step-by-step guide to the code, in build order |
| [docs/UI_DESIGN.md](docs/UI_DESIGN.md) | Web UI: audit, design system (tokens, severity and status scale), accessibility, decisions, before and after screenshots |
| [docs/REGIONAL_LLM_EVAL.md](docs/REGIONAL_LLM_EVAL.md) | Module 8 local-LLM evaluation on synthetic snippets |
| [deploy/README.md](deploy/README.md) | Deployment runbook (compose, Keycloak MFA, Vault, Kubernetes, Module 8 operations) |

## Quick start (local dev stack)
Needs Docker with compose, `uv` and Node 20. Host ports 8088 (app), 8080 (Keycloak) and 8025 (Mailpit), all on 127.0.0.1.
```
make gen-env   # .env with random local secrets (gitignored)
make up        # build, start, wait until healthy, bootstrap (ATT&CK sync)
make e2e       # scripted OIDC + TOTP login, RBAC and Module 8 page checks
make clean     # stop and delete the stack's volumes
```
Open http://localhost:8088 and log in as a demo user (admin, analyst or viewer; passwords are the `KC_DEMO_*_PASSWORD` values in .env, and `make totp USER=analyst` prints the current code). Tests: `make test` and `make lint`; manifests: `make k8s-validate`. Details: deploy/README.md and docs/STEP_BY_STEP.md.

## Guardrails
- Monitors only verified, organization-owned assets (domains, IP ranges, brands) and accounts covered by policy or consent.
- No endpoint looks up or profiles individuals by email, phone number or handle.
- Every check records its lawful basis and purpose; personal data is minimized, encrypted and purged on schedule.
- Amendment (owner-approved 2026-12-02), the boundary of Module 8: only published threat information, from the admin-approved registry; no scanning, probing or logging into third-party assets; no contact with actors. Published means news, advisories, vendor research, public channel posts and leak-site listings about third parties; personal data is masked before storage. Telegram content is never sent to any LLM until a lawyer approves it (a recorded legal reference); regional classification uses a local model, so collected text does not leave the host. Onion leak-site listings are read only through Tor by an opt-in worker, from addresses the owner enters personally; their content never reaches any LLM and is never published.

## Repository layout (design target; the actual package tree is in docs/STEP_BY_STEP.md)
```
sentinelcti/
├── README.md
├── Makefile                     # up, down, test, lint, k8s-validate
├── .env.example
├── docker-compose.yml           # api, worker, beat, web, postgres, redis, opensearch, keycloak, vault, mailpit
├── .github/workflows/ci.yml     # lint, types, tests, SAST, deps audit, image scan, SBOM, manifests
├── docs/
├── backend/
│   ├── pyproject.toml
│   ├── Dockerfile
│   ├── migrations/              # Alembic
│   ├── app/
│   │   ├── main.py              # app factory, middleware, routers
│   │   ├── config.py
│   │   ├── db.py
│   │   ├── models/              # SQLAlchemy 2.0, one module per domain
│   │   ├── schemas/             # Pydantic v2 request/response models
│   │   ├── security/            # oidc, sessions, rbac, csrf, ratelimit, headers
│   │   ├── core/                # audit, crypto, secrets, events (outbox), privacy
│   │   ├── api/v1/              # auth, iocs, vulns, feeds, exposures, alerts, rules, channels, reports, assets, audit, stream
│   │   ├── feeds/               # nvd, cisa_kev, urlhaus, malwarebazaar, threatfox, otx, misp
│   │   ├── intel/               # canonicalize, stix, scoring, ingest, search, matching
│   │   ├── exposure/            # hibp client, diff/ingest, workflow, reset providers
│   │   ├── alerting/            # severity, rule engine, dispatcher, channels/, ssrf guard
│   │   ├── reporting/           # csv (injection-safe), pdf, schedules
│   │   └── workers/             # celery app, tasks, beat schedule
│   └── tests/                   # unit/, integration/, fixtures/ (recorded API responses)
├── frontend/
│   ├── package.json
│   ├── Dockerfile
│   └── src/
│       ├── app/                 # dashboard, iocs, vulnerabilities, exposures, alerts, rules, reports, assets, audit, settings
│       ├── components/
│       └── lib/                 # api client, SSE hook, session
└── deploy/
    ├── keycloak/                # dev realm export
    ├── vault/                   # dev init, policies
    ├── opensearch/              # index template
    └── k8s/
        ├── base/
        └── overlays/{dev,prod}/
```
