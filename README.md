# SentinelCTI

Cyber threat intelligence and security monitoring for a SOC defending its own organization and its own customers.

Status: design complete (deliverables 1–2). Next: MVP build of modules 1 (threat feeds), 2 (breach exposure) and 7 (alerting & reporting).

## Documents
| File | Contents |
|---|---|
| [docs/architecture.html](docs/architecture.html) | Architecture diagram (open in a browser) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, flows, security architecture, scoring models, decisions |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | ERD, tables, constraints, data classification, retention |
| [docs/BACKLOG.md](docs/BACKLOG.md) | Phased MVP backlog with acceptance criteria |
| docs/THREAT_MODEL.md, docs/DPIA.md | Deliverable 4 (planned) |

## Guardrails
- Monitors only verified, organization-owned assets (domains, IP ranges, brands) and accounts covered by policy or consent.
- No endpoint looks up or profiles individuals by email, phone number or handle.
- Every check records its lawful basis and purpose; personal data is minimized, encrypted and purged on schedule.

## Repository layout (target)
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
