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
- LK-01: Approved-source registry. A legal sign-off reference is required per source. (Module 8 built one for its own sources in RG-01; Module 5 can reuse the pattern.)
- LK-02: Collectors for public paste sites and approved public channels; keyword/domain watch.
- LK-03: Redaction at capture (secrets and PII masked), a human review queue, and escalation to an alert only by a reviewer.

## Module 8 — Central Asia threat feed (seven stages, one branch and PR each)
Published threat information about UZ, KZ, KG, TJ and TM, collected only from the admin-approved source registry
(the owner-approved amendment to guardrail 1, 2026-12-02). It never scans, probes or logs into third-party assets
and never contacts threat actors. RG-01 delivers the registry that LK-01 asks for (a legal reference per source) for
this module's sources; LK-02/LK-03 stay open for Module 5.

| ID | Stage | Item | Acceptance criteria | Status |
|---|---|---|---|---|
| RG-01 | 1 | Foundation (`feat/regional-1-foundation`) | One connector type serves many feed sources (`feed_sources.connector`, `module`, `config`); `redact_text()` masks PII and secrets before storage; migration 0002 with the regional tables and a drift test; `report` sink (masked, deduplicated items, `regional.item_created`); registry with 29 verified candidates and `legal_ref` per source; region dictionary and matcher; RIPE IP-to-country parser (refresh off); `/regional` API, RBAC and UI pages; no collectors | Done |
| RG-02 | 2 | Open-web ingest (`feat/regional-2-ingest`) | Connectors `rss` (defusedxml), `html` (selectors, robots.txt), `gdelt`, `ransomwarelive` (internal corroboration until legal review); pipeline normalize → region filter → dedupe (URL, simhash, shared CVE/IOC/victim) → incidents with noisy-OR confidence → classify; local LLM (Ollama via `ollama-proxy`) behind a daily cap, cache and Telegram gate with a deterministic fallback; global-critical from `vuln.kev_added`; regional feed and incident UI; prompt-injection fixtures; live eval in docs/REGIONAL_LLM_EVAL.md | Built (in review) |
| RG-02a | 2+ | Hosted LLM fallback (OpenRouter or similar) | **Undecided** (owner). Would need a DPA, a transfer assessment (DPIA §2.4), a key in Integrations, a per-provider cap and the same post-validation; the provider field and usage table are ready (`llm.provider`) | Open |
| RG-02b | 2+ | IP→country for IOCs and hosts | `ip_country_ranges` is filled only after the owner clears the RIPE NCC delegated-file terms; then schedule `sentinel.regional.refresh_ip_country` and add IP evidence to the region score | Blocked (legal) |
| RG-02c | 2+ | ransomware.live terms and lawful basis | Confirm the PRO API terms allow internal corroboration and storage of masked organisation names; until then sources stay `publication_policy=never` | Open (legal) |
| RG-02e | 2+ | `feed.failed` alert rules for regional sources | The `feed.source_key` condition field is an enum of the built-in intel feed keys, so a rule cannot target a regional source key; make it a free-text/pattern field (or add a `feed.module` field) and extend the alerting parity tests | Open |
| RG-02d | 2+ | Remaining DPIA actions for Module 8 | DA-12 (full Module 8 section: data subjects in published reports, local law per country), plus DA-01…DA-11 as they apply to regional sources | Open |
| RG-03 | 3 | Publishing to a Telegram channel and the daily digest (`feat/regional-3-publish`) | `telegram` output channel (save-time `getMe`/`getChat`/`getChatMember` with `can_post_messages`, precise errors, token in Vault, never in URLs, errors or logs); Bot API HTML rendering (escaped, defanged, one source link, ≤ 4096 after entity parsing, no link preview); publication matrix (reliability × claim × independent `source_family` count), most restrictive of matrix, source policy, settings, Telegram cap (`review`) and ransomware.live/onion (`never`); one post per incident (partial unique index), updates as replies, 429 `retry_after`, 1 msg/s per chat, backoff and dead letter; daily digest at 09:00 Asia/Tashkent, once per date; review queue, approve/reject/edit-summary (audited), publication log (730 d); nothing in `alerts`/`notifications`; `make load-secrets` creates the disabled feed channel; `make regional-smoke CONFIRM=yes` built and **not run** (owner consent). **Decisions:** publishing is off by default and has its own audited switch; switching it on posts only incidents seen afterwards or approved by an analyst (no backlog flood); only channels marked `regional_feed` receive posts; the victim is named only with `victim_disclosure = named` and an A–B source or two independent families; the incident title is never posted; updates only when the severity rises or a claim is confirmed; posts and digest lines nobody reviewed carry the template summary, not the LLM summary (lead review: it may name an organisation or overstate a claim), unless an analyst approved the incident or wrote the summary, or an admin turns on `publishing.auto_llm_summary` (default off, audited) | Done |
| RG-03a | 3+ | Native-speaker review of the Uzbek post and digest wording | `app/regional/publish/render.py` strings marked `# review` (labels, severities, categories, sectors, countries, digest header) | Open |
| RG-03b | 3+ | Live smoke of the bot | With the owner's consent: `make load-secrets`, enable the channel, `make regional-smoke CONFIRM=yes`; compare the post with the preview in Publication review | Open (owner) |
| RG-03c | 3+ | `regional.item_published` and the item `published` status | Not written yet: the publication log is per incident; decide whether items need the status (e.g. for the feed UI) or drop it from the vocabulary | Open |
| RG-03d | 3+ | 429 `retry_after` for alert deliveries | The `telegram` channel delivers alerts through the shared notification backoff, which does not read `retry_after` (the publication path does); add it to `app/outputs/delivery.py` if alert volume to Telegram grows | Open |
| RG-04 | 4 | Reading Telegram (`feat/regional-4-telegram`) | `telegram_web` (t.me/s, no account) by default; optional `telegram_mtproto` (Telethon 1.46) with a read-only request allowlist, no joins, invite links only with a recorded approval (and still not joined), API credentials and session encrypted with Vault Transit; interactive `make telegram-login`/`telegram-logout`; flood waits pause the source (`next_run_at`); sender, forward, reply, reaction and view data never stored; Telegram badge and message link in the UI. **Owner decision 2026-12-02:** built, and the MTProto login is allowed before the lawyer's answer to L7; the owner accepts that risk; the Telegram→LLM gate stays closed unless `telegram_content_allowed` and a legal reference are both set | Built (in review) |
| RG-10 | 4+ | Lawyer question L7 (Telegram terms) | Answer: (a) reading public channels through the web preview or a separate account, (b) analysing Telegram text with an LLM (Content Licensing & AI Scraping terms, Bot Developer Terms 4.3), (c) whether showing channel content in the UI falls under API Terms 3.3 (sponsored messages). Until then the Telegram→LLM gate stays closed | Open (legal) |
| RG-11 | 4+ | Joining private channels by invite link | Needs explicit owner approval per channel (`invite_approval_ref` is already stored and audited); add `messages.CheckChatInvite`/`ImportChatInvite` to a separate, audited join mode; never join groups; today such sources fail with `invite_join_not_implemented` | Open (owner) |
| RG-12 | 4+ | MTProto egress in Kubernetes | Deploy a separate `telegram-reader` (queue or worker) with the NetworkPolicy example from `deploy/k8s/base/networkpolicies.yaml` (Telegram ranges from core.telegram.org/resources/cidr.txt, copied 2026-12-02); automate a check that the copied ranges still match the published list; Compose has no egress enforcement for MTProto | Open |
| RG-13 | 4+ | Live smoke of the t.me/s selectors | The web-preview parser was built against synthetic fixtures (Telegram was not contacted); run one `telegram_web` source once and compare the stored fields with the channel page | Open (owner) |
| RG-05 | 5 | Image analysis (`feat/regional-5-media`) | JPEG/PNG/WebP only (Content-Type **and** magic bytes, ≤ 5 MB, ≤ 40 MP, ≤ 4 per item, no trailing data or appended ZIP); images from `telegram_web` (Telegram CDN `cdn1`-`cdn5.telesco.pe`), `rss` enclosures and `html` `og:image` on the source's own or allowed hosts, never onion; sha256 dedupe; quarantine volume with a strict 7-day deadline (no legal-hold extension, deleted before the deadline by the media worker's 15-minute purge, orphan sweep); decoding in an rlimited child process (Pillow 13, `MAX_IMAGE_PIXELS`, bomb warnings as errors) that writes a metadata-free PNG and deletes the original; Tesseract 5.5 (`rus+eng+uzb+uzb_cyrl+kaz+kir+tgk`) in the same sandbox; OCR text masked; MRZ / ID-label / people-list detector: file deleted, item to review, incident capped at review, no LLM; optional vision (`qwen3.5:9b`, Ollama `images`) behind both media switches, the LLM switch, the Telegram gate, the cap and the lock, post-validated; derived fields only in the API/UI; `media-worker` image, compose profile `media`, Kubernetes deployment (replicas 0), CI OCR job. **Decisions:** both switches off by default; an image whose OCR fails is never sent to a model; `telegram-cdn.org` is not allowed until confirmed | Done |
| RG-05a | 5+ | MTProto media | `telegram_mtproto` keeps only attachment metadata hashes (Stage 4); downloading photos through MTProto (`upload.GetFile`, size limits, the read-only allowlist) is not implemented | Open |
| RG-05b | 5+ | Live smoke of image analysis | With the owner's consent: start profile `media`, switch analysis on for one `telegram_web` and one `rss` source, confirm the Telegram CDN hosts (`cdn*.telesco.pe`; `cdn4.telegram-cdn.org` seen in a third-party sample is not allowed yet) and the OCR quality on real images; then decide on the vision switch | Open (owner) |
| RG-05c | 5+ | Photos of people without text | The personal-data detector reads OCR text only: a face or a photo of a person without text is kept as a sanitized PNG for up to 7 days and may be described by the vision model when it is on (DPIA §8, Stage 5). Options: a local face detector that deletes such images, or keep the vision switch off | Open (DPO) |
| RG-06 | 6 | Onion listings (`feat/regional-6-darkweb`) | `onion` connector: v3 addresses only (the owner types them in; never seeded, searched for or proposed), the configured `list_paths` (1–10) only, through Tor only (`socks5h`, `trust_env=False`, `getaddrinfo` never called, no clearnet fallback: Tor down fails the run), 200 and `text/html` only (checked before the body), ≤ 2 MB also after decompression, no redirects, cookies, JavaScript, forms, downloads or links read; login/CAPTCHA pages fail the run; CSS-selector profile; extracts the claimed victim (masked, replaced by `[claimed victim]` in the text), title, date and the configured group; no URL stored; `regional:configure` + `legal_ref`, `source_type = onion_site`, policy locked to `never` (409), processing record `darkweb_watch`; LLM gate `onion_gate` with no override; soft warning (audited) when an enabled ransomware.live source reports the same group; `darkweb-worker` (queue `darkweb`, one queued pull per source) and `tor` (Debian trixie 0.4.9.15, `OnionTrafficOnly`, `SafeSocks 1`, no DNS/control port) under compose profile `darkweb`; Kubernetes deployments (replicas 0), NetworkPolicies (worker → tor and data stores only, no DNS; tor → public internet), `make darkweb-check`; `app.core.ssrf` refuses `.onion` before any lookup (RFC 7686); Sources page warning, "Onion" badges, no links. **Not run here:** the tor image and the containers were never built or started (owner rule) | Done |
| RG-06a | 6+ | Live check of the darkweb profile | With the owner's consent: `docker compose --profile darkweb up -d`, `make darkweb-check` (all three PASS), then one owner-entered onion source with its `legal_ref` and selector profile; compare the stored claims with the listing. In Kubernetes: scale tor, then the worker, and run the same check in the pod (it also proves the CNI enforces the policies) | Open (owner) |
| RG-06b | 6+ | Local-law view on reading leak sites | Lawyer: reading onion leak-site listings from the platform's location and for the five countries; the `legal_ref` of every onion source should point to it (DPIA §8.2 Stage 6) | Open (legal) |
| RG-06c | 6+ | Tor hardening follow-ups | Rebuild the tor image for Debian security updates (trixie ships 0.4.9.15; upstream stable is 0.4.9.17); consider the Tor Project's own Debian repository; drop `allow-dns` for the tor pod once tested; review `SENTINEL_DARKWEB_USER_AGENT` against the current Tor Browser release | Open |
| RG-07 | 7 | UI completion, documents and threat model (`feat/regional-7-docs`) | THREAT_MODEL AC-13…AC-20; DPIA §8.2 rewritten and DA-12 closed; LIA Part D; deploy/README; e2e smoke | Planned |

## Phase 6 — Scale and assurance
TAXII 2.1 server, SCIM provisioning, HA/DR drills, external penetration test, ASVS L2 verification.
