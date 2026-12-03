# SentinelCTI — Architecture

Status: v0.1, design baseline for the MVP (modules 1, 2, 7), kept in line with the code as modules land. Module 8 (Central Asia threat feed) is described as built through its Stage 7: §1, §2, §3.1a–§3.1g, §4.5 and §6.
Diagram: [architecture.html](architecture.html) (open in a browser; it shows the MVP baseline of 2026-11-25, not Module 8). Schema: [DATA_MODEL.md](DATA_MODEL.md). Plan: [BACKLOG.md](BACKLOG.md).

## 1. Scope and guardrails

SentinelCTI is an internal SOC platform. It watches external threats against the organization's own assets and reduces fraud against its own customers' accounts. The guardrails in the brief are design constraints with technical enforcement, not policy text:

| Guardrail | How it is enforced |
|---|---|
| Monitor only org-owned assets | Every monitored target is an `assets` row with `verified_at` + `verification_method` (DNS TXT, HIBP domain verification, IPAM/registrar import, manual with approver). Jobs select only verified assets; a DB CHECK stops `monitor_hibp` on unverified or non-domain assets; APIs reject checks against unregistered targets. |
| No profiling of private individuals | No endpoint accepts an arbitrary email, phone number or handle to look up. Module 2 queries *domains*, only verified ones. Module 6 scores only the identifier a user submits to the org's own service, in-line, returning a score + reason codes; identifiers are kept only as keyed HMACs with short retention, never joined across identifiers, and there is no search-by-identifier API. Feed connectors drop email-type indicators. No cross-platform account-discovery integrations. |
| Lawful basis on every check | A `processing_records` row with NOT NULL `lawful_basis` and `purpose` is written in the same transaction as every check (feed run, HIBP search, ASM scan, identity check, paste watch). Feed runs and exposures reference it through NOT NULL foreign keys, so a check without a basis cannot be stored. |
| Data minimization and retention | Only fields needed for detection and response are stored (classification per column in DATA_MODEL.md). Raw feed payloads are not persisted; reporter handles are dropped. `retention_policies` + a nightly purge task; audit retention through partition rotation with hash-chain anchors. |
| Module 8: only published threat information, from the admin-approved registry; no scanning, probing or logging into third-party assets; no contact with actors (amendment to guardrail 1, owner-approved 2026-12-02) | Module 8 (Central Asia threat feed) reads only sources in the admin-approved registry: a `regional_source_profiles` row with a NOT NULL `legal_ref` and approver exists for every regional `feed_sources` row, sources are created disabled, and onion candidates are impossible (DB CHECK): an onion address exists only if the owner types it in. Collectors read published pages, feeds and APIs through host-pinned fetchers (`app.regional.fetch`: robots.txt, no cookies or credentials; 401/403/429 and challenge, login or CAPTCHA pages end the run); no code path scans, probes, submits a form, logs into a third-party asset or contacts a threat actor. The optional MTProto reader logs into the organisation's own dedicated Telegram account (owner decision 2026-12-02) and is read-only by an allowlist of requests, with no joins (§3.1f). Text is masked by `app.core.redact` before it is stored (raw text is never persisted); every collection run writes a `regional_watch` processing record (`darkweb_watch` for onion sources). Telegram content is not sent to any LLM (local or external): `regional_settings.llm.telegram_content_allowed` defaults to false, can only be switched on with a legal reference (audited), and the pipeline's gate needs both the flag and the reference. Classification uses a local model on the host (no cross-border transfer); it sees only stored, masked, truncated text. Onion leak-site listings (Stage 6) are read passively (listing pages only: no login, forms, CAPTCHA, JavaScript or downloads) by the opt-in `darkweb-worker` through Tor only; their content never reaches any LLM (a gate with no override) and is never published (policy locked to `never`). Every Module 8 switch (each source, the LLM, image analysis, publishing) starts off (STEP_BY_STEP, Module 8 operator checklist). |

Single tenant: one organization. Multi-tenancy (MSSP) is out of scope; it could be added later with an `org_id` column and Postgres row-level security.

## 2. Components

| Component | Technology | Responsibility | Scaling / HA |
|---|---|---|---|
| Ingress | NGINX Ingress or Traefik | TLS 1.2+, HSTS, body-size limits, coarse rate limiting, routes `/` → web and `/api` → api | 2 replicas |
| Web | Next.js (App Router), TypeScript, Tailwind, Recharts | SOC console with dark and light themes (design system in `docs/UI_DESIGN.md`). Holds no tokens; calls same-origin `/api` with the session cookie; SSE for live updates | Stateless, 2+ replicas |
| API | FastAPI on uvicorn | OIDC BFF (code + PKCE), server-side sessions, RBAC, CSRF, validation, rate limits, audit, REST `/api/v1`, SSE, STIX export | Stateless, HPA |
| Workers | Celery 5 | Queues `feeds`, `enrich`, `alerts`, `notify`, `reports`, `maintenance`, `regional` (M8 pulls, pipeline and publishing; the Compose `worker` consumes it, Kubernetes runs its own `regional-worker`), `media` (M8 image analysis; only the opt-in `media-worker`, the one image with Tesseract), `darkweb` (M8 onion listings; only the opt-in `darkweb-worker`, whose one way out is Tor); idempotent tasks, `acks_late`, retries with jittered backoff | Scale per queue |
| Local LLM (optional, M8) | Ollama on the host (`qwen3.5:9b`) behind `ollama-proxy` (`app/regional/llm/gateway.py`) | Classifies masked regional items (and, with the vision switch, describes sanitized images); allowlist `POST /api/chat`, `GET /api/tags`, `GET /api/version` only; used only while `regional_settings.llm.enabled` (default off) | One host; calls serialized by a Redis lock; compose profile `llm` |
| Scheduler | Celery Beat | Feed pulls (intel and regional sources alike), HIBP checks, decay/expiry, retention purge, reports, ATT&CK sync | Exactly 1 replica |
| Redis | Redis 7 | Celery broker, sessions, rate-limit counters, pub/sub for SSE | Sentinel or managed; AOF |
| PostgreSQL | PostgreSQL 16 | Source of truth, audit log, event outbox | Managed or CloudNativePG; PITR |
| OpenSearch | OpenSearch 2.x | IOC search index, derived from PG through the outbox; full rebuild task | 3 nodes in prod |
| Report store | PVC (dev), S3-compatible with Object Lock (prod) | Generated PDF/CSV, daily audit-chain anchors | — |
| IdP | Keycloak (dev); corporate IdP in prod (Entra ID, Okta, Google) | OIDC, MFA (TOTP/WebAuthn), role claims | Managed |
| Vault | HashiCorp Vault (or OpenBao) | KV v2 for infra secrets; Transit for envelope encryption of integration keys and PII fields | HA raft |
| Egress proxy | Squid or Envoy | FQDN allowlist for all outbound HTTP(S) from workers; access logs to the SIEM. Module 8 exceptions (§4.5): the `darkweb-worker`'s only route is Tor, and MTProto (not HTTP) cannot pass the proxy | 2 replicas |
| Tor (optional, M8) | Tor 0.4.9 from Debian trixie (`deploy/tor`) | SOCKS5 proxy for the `darkweb-worker` only: `OnionTrafficOnly` (no clearnet exits), `SafeSocks 1`, client only, no DNS or control port (§3.1e); in Kubernetes the pod gets no cluster DNS either (§4.5) | 1 replica; compose profile `darkweb`, Kubernetes replicas 0 |

## 3. Key flows

### 3.1 Feed ingestion (M1)
1. Beat enqueues `feeds.pull(source)` on the source's interval.
2. The worker writes a `processing_records` row (basis `legitimate_interests`, purpose "network and information security: threat intelligence", GDPR Recital 49, LIA reference) and a `feed_runs` row referencing it.
3. It loads the source API key: Transit ciphertext from `integrations`, decrypted by Vault, held in memory for the task only and never logged.
4. It fetches incrementally using the stored cursor (NVD `lastModStartDate`/`lastModEndDate`, OTX `modified_since`, abuse.ch "recent" windows), honoring per-source rate limits, timeouts and a response-size cap.
5. It canonicalizes each observable (refang, IDNA, bogon drop, hash-type check), drops allowlisted values, and builds STIX 2.1 objects: Indicator + SCO, plus Malware or Vulnerability where relevant.
6. It upserts `iocs` on the deterministic id `uuid5(NS, type + ":" + value)`, upserts `ioc_sightings` per (ioc, source), and recomputes confidence and `expires_at`.
7. It writes `event_outbox` rows (`ioc.created`, `vuln.kev_added`, …) in the same transaction.
8. The outbox dispatcher fans out to (a) an OpenSearch bulk index and (b) the rule engine, which creates alerts.

### 3.1a Regional threat feed (M8, stage 1)
`feed_sources` now separates the *source* (`key`, a row) from the *connector type* (`connector`): one connector serves many sources, each with its own non-secret `config`, cursor, schedule, run history, processing record and advisory lock (`app.feeds.locks` hashes the key to a signed int8). Regional sources (`module='regional'`) are created disabled through the registry (`POST /regional/sources` or by approving a seeded candidate), each with a `legal_ref` and approver. A run of a regional source records `check_type='regional_watch'`; its batches carry `ReportObservation`s, which the `report` sink (`app.regional.sink`) turns into `regional_items`: HTML stripped with nh3, personal data and secrets masked with `redact_text`, title/snippet cut on word boundaries, URL canonicalized without tracking parameters and hashed, de-duplicated per source (a re-sighting only moves `last_seen_at`), and announced with `regional.item_created` (ids only). Stages 2–7 built the rest on top: the pipeline (§3.1b), publishing (§3.1c), image analysis (§3.1d), onion listings (§3.1e), Telegram reading (§3.1f) and the overview, item status and alert hooks (§3.1g).

### 3.1b Regional pipeline (M8, stage 2)
Collectors (`app/regional/connectors`): `rss` (defusedxml), `html` (CSS selector profile, robots.txt), `gdelt` (DOC 2.0 `ArtList`, window from the cursor to now, titles only) and `ransomwarelive` (PRO API, `X-API-KEY` from integration `ransomwarelive`, organisation-level fields only, publication locked to `never`). Every request goes through `app.regional.fetch`: pinned hosts (config URL hosts + `allowed_hosts`, or the fixed API host), redirects only within those hosts, per-host spacing, size caps, conditional GET, no cookies or credentials; 401/403/429 and challenge pages end the run with a sanitized error. Only the `html` connector follows links, and only to listed article URLs on its pinned hosts.

`sentinel.regional.pull` (queue `regional`) runs a source through the shared feed runner, then sends the run's new items to `sentinel.regional.process` in chunks of 20; `process_pending` (every 5 min) picks up items still `new` after 10 minutes. `app.regional.pipeline.process` per item, idempotently (`SELECT … FOR UPDATE SKIP LOCKED` on `status='new'`):
1. language heuristic; verbatim CVE ids; **defanged-only** IOCs (`hxxp`, `[.]`) go to the indicator store through the existing sink at confidence 30 (plain hosts such as a victim's domain are kept as `mentions`, never IOCs); 64-bit SimHash.
2. region score from the dictionary (country/city/TLD/org/actor terms; keyword terms never count), URL ccTLD +15, CERT/regulator focus country +30, vendor-research +10 only for countries with own evidence, structured country (ransomware.live) 100. Below the borderline (default half of `region_min_score`): the item is deleted and tombstoned. Between: `needs_review` unless the LLM confirms.
3. rules classification (keyword categories, sector from org terms and structured data, severity floors: critical sector +1, claim -1, KEV >= high), then the optional LLM refinement (below).
4. clustering under a transaction advisory lock: same canonical URL, same victim key (masked, legal forms removed, SHA-256) within 14 days, a shared CVE or IOC within 30 days, or SimHash distance <= 3 within 7 days; else a new incident.
5. incident refresh: confidence = noisy-OR over the best item of each independent `source_family` (Admiralty A 0.9, B 0.75, C 0.6, D 0.4, E 0.2, F 0.3), `is_claim` while every item is a claim, severity = max, the LLM summary or an Uzbek template summary (never overwriting an analyst's).
6. asset match: verified domain/hostname assets in text or hosts, brand assets with `monitor_brand` as whole words; emits `regional.asset_match` (an alert event type with the full rule/scoring parity).
7. unknown CVEs are queued once a day each for an NVD lookup (`sentinel.feeds.nvd_lookup_cves`); news never feeds the vulnerability store directly.

`vuln.kev_added` creates (once per CVE) a global-critical incident when `regional_settings.global_critical_enabled`; regional reports that name the CVE join it by shared-CVE clustering.

**Local LLM** (`app/regional/llm`). The owner chose a local model: Ollama on the host, `qwen3.5:9b`, called through `/api/chat` with a JSON-schema `format`, `think:false`, temperature 0 and a 180 s timeout. Called only when all hold: LLM enabled in settings, `SENTINEL_REGIONAL_LLM_URL` set and the model healthy, the Telegram gate passes, the daily call cap (`max_daily_calls`, UTC day) is not reached, and the single in-flight Redis lock is free. Results are cached for 30 days by `sha256(prompt version | provider | model | masked input)`. The prompt holds rules only; the item sits in a `<data>` block whose tags are neutralized. Post-validation drops countries without evidence in the input and drops `summary_uz` when it is mostly Cyrillic, names another country, carries a CVE/IP/domain not in the input or breaks the 20-600 character limit (reasons are counted, never logged with text). Any failure keeps the rules result with a reason code in `classify_note`.

**`ollama-proxy`** (compose profile `llm`, host network): `app/regional/llm/gateway.py`, a dependency-free ASGI forwarder bound to `${OLLAMA_PROXY_BIND:-172.17.0.1}:11434` that passes only `POST /api/chat`, `GET /api/tags` and `GET /api/version` to the host's `127.0.0.1:11434` (403 otherwise, so containers cannot pull, delete, create or push models), caps bodies at 6 MB (the base64 image of the stage 5 vision step; it was 256 KB before), forwards no headers but `Content-Type`, drops query strings and streams responses. The worker reaches it as `host.docker.internal:11434` (`extra_hosts: host-gateway`). Host Ollama itself is not reconfigured.

### 3.1c Publishing to Telegram (M8, stage 3)
Incidents are posted to the organisation's Telegram channel by a bot (Bot API `sendMessage`, HTML parse mode), with
a daily digest for lower severities. Code: `app/outputs/channels/telegram.py` (the `telegram` channel type) and
`app/regional/publish/` (`policy`, `render`, `sender`, `digest`). Publishing is **off by default**
(`regional_settings.publishing.enabled`); while off, the decision is still computed and the review queue works, but
nothing is planned or sent. Nothing is written to `alerts` or `notifications`: the log is `regional_publications`.

1. **Decide** (`sentinel.regional.publish_due`, every minute, queue `regional`): for incidents seen in the last 72 h,
   `policy.decide` takes the most restrictive of: the matrix below (best source grade, claim flag, ≥ 2 independent
   `source_family` values), each source's `publication_policy` (`review` when it has no profile), the settings entry
   `publication_policy_by_reliability` for that source's grade, a `review` cap for Telegram sources, and `never`
   for ransomware.live and onion sources. No registry source (a KEV-only incident) means `review`. The result is
   stored in `regional_incidents.publish_decision`.

   | Best grade | No claim, 1 family | No claim, ≥ 2 families | Claim, 1 family | Claim, ≥ 2 families |
   |---|---|---|---|---|
   | A-B | auto | auto | review | auto_labeled |
   | C-D | auto_labeled | auto | review | auto_labeled |
   | E-F | review | auto_labeled | review | review |

   An incident is publishable when it is confirmed (relevant items, an analyst's `relevant`, global critical, or an
   approved publication), not rejected, and `auto`/`auto_labeled`, or `review` with `publish_review = approved`
   (`POST /regional/incidents/{id}/publish`). `auto_labeled` posts carry an "unverified" label; claims carry a claim
   label.
2. **Plan** (same task, under a transaction advisory lock): incidents at or above `immediate_min_severity` (default
   `high`) get one `post` row per enabled `telegram` channel with `config.regional_feed = true` (insert with
   `ON CONFLICT DO NOTHING` on the partial unique index `(incident_id, channel_id) WHERE kind = 'post'`). Only
   incidents seen after `publishing.enabled_at`, or approved by an analyst, count: switching publishing on never
   posts the backlog. A sent post gets an `update` row (a reply to the post) when the severity rises or a claim is
   confirmed; an approved `review` incident goes back to the queue first.
3. **Send** (same task): due rows (`pending`/`retrying`, `FOR UPDATE SKIP LOCKED`, 30 per run) are rendered at send
   time from the current incident (`render.render_post`), throttled to one message per second per chat (Redis
   `SET NX PX 1000`), and sent with `link_preview_options.is_disabled` and, for updates, `reply_parameters`
   (`allow_sending_without_reply`). Errors back off as notifications do (`app.outputs.delivery.backoff_delay`, dead
   after `MAX_ATTEMPTS`); a 429 waits `parameters.retry_after` and holds the chat for that long. Rows never
   attempted within 24 h of being planned fail as stale; a row whose channel was disabled, or whose incident is no
   longer publishable, fails without a request.
4. **Digest** (`sentinel.regional.digest`, every minute; acts once the local time passes `digest.time` in
   `digest.timezone`, default 09:00 Asia/Tashkent): one `digest` row per feed channel and local date (partial
   unique index `(channel_id, digest_date) WHERE kind = 'digest'`, so reruns never send a second digest), listing up
   to 100 publishable incidents below the immediate threshold with activity in the 24 h before the digest time (a
   new report, or an approval), one line each (severity emoji, category, countries, the claim and unverified
   labels, confidence, a short summary and the link); what does not fit in 4096 characters is counted. An empty
   digest is not sent.

**Rendering.** Bot API HTML with `<b>`, `<i>` and `<a href>` only; all text is escaped (`&lt; &gt; &amp; &quot;`) and
URLs, IPs and domains in it are defanged. A post has: severity emoji and category in Uzbek, countries, the Uzbek
summary (`policy.use_stored_summary`: an analyst's summary always; the LLM summary only once an analyst approved the
publication, or with the admin opt-in `publishing.auto_llm_summary`, default off; otherwise the template summary
built from the structured fields, which names no one), "Tashkilot: <name>" only when the victim may be named (else sector + country), CVE ids,
confidence and source counts, the claim / unverified labels, at most one link (the best-graded stored source URL,
never onion, ransomware.live or download URLs) and hashtags (`#UZ #ransomware`, `#KEV`). The incident title is never
posted. The 4096-character limit is checked on the visible text after entity parsing, counted in UTF-16 code units
(conservative); the summary is shortened to fit. Uzbek wording awaits a native speaker's review.

**Victim name.** Only when `victim_disclosure = named` (set by `regional:review`) **and** the incident has a
reliability A-B source or ≥ 2 independent source families. Any summary that contains the claimed victim is
replaced by the template summary when the name may not be shown.

**Bot.** `TelegramChannel` checks the bot on save and on the channel test (`getMe`, `getChat` must be a channel, `getChatMember` must be
administrator with `can_post_messages`, or the creator) with precise errors. The token is the Vault-encrypted
channel secret; it appears only in the request path, which `redact_url` masks (`/bot***`), and is scrubbed from
errors (`sanitize_error(secrets=[token])`) and from `httpx`/`httpcore` log records. The same channel type also
delivers alerts (`send`). `make load-secrets` creates the feed channel, disabled, from `TELEGRAM_BOT_TOKEN` and
`TELEGRAM_CHANNEL_ID`; `make regional-smoke CONFIRM=yes` sends one test post (owner consent only).

### 3.1d Image analysis (M8, stage 5)
Images attached to regional reports are read for what they say (a defacement banner, a leak-claim screenshot, a
phishing page), never kept as images. Code: `app/regional/media/`. **Off by default** twice over: the switch
`regional_settings.media.enabled` (admin, audited, `PUT /regional/settings/media`) and the `media-worker` itself,
which runs only under compose profile `media` (Kubernetes: `media-worker`, replicas 0). While off, no image URL is
kept and nothing is fetched.

1. **URLs** (`policy.pick_urls`, in the sink): up to 4 per item, kept in `regional_items.media_urls` only while
   analysis is on, and only from `telegram_web` (photos on Telegram's CDN `cdn1`-`cdn5.telesco.pe`), `rss`
   (enclosures, `media:content`, Atom enclosure links with an image type) and `html` (the article's `og:image`) on
   the source's own or `allowed_hosts` hosts. https, default port, no user-info, ≤ 2048 characters, and the URL
   must survive `redact_text` unchanged. No MTProto media (backlog), no onion images, nothing from ransomware.live
   or GDELT.
2. **Intake** (`sentinel.media.intake`, queue `media`, queued by the pipeline for kept items: `relevant`,
   `needs_review`, `published`): the URLs are claimed (emptied) in one transaction, fetched one at a time through
   the host-pinned `SourceFetcher` (SSRF check, same-host redirects, robots.txt, per-host spacing) with a 5 MB cap;
   `policy.check_file` demands JPEG, PNG or WebP by Content-Type **and** magic bytes, the container must end where
   the format ends and no ZIP directory may sit in the tail (polyglots are refused). The sha256 of the bytes is the
   key: a known image is only linked (`regional_items.media_sha256`); a new one goes to the quarantine volume
   (`incoming/<sha256>.<ext>`, 0600) with a `queued` `regional_media` row and a deadline of 7 days at most.
3. **Decode** (`sentinel.media.process`): `decode.py` runs as `python -I decode.py` in a child process started by a
   launcher that sets rlimits on itself and then `exec`s (no `preexec_fn` in the threaded worker): 1.5 GiB address
   space, CPU seconds and a wall clock (30 s), 128 MB written, 64 open files, no core dumps, a minimal environment
   (no secrets) and closed stdin. Pillow 13 opens the file with exactly one format, `MAX_IMAGE_PIXELS` = 40 MP and
   `DecompressionBombWarning` raised as an error; EXIF orientation is applied, then only the pixels are copied into
   a new PNG (`png/<sha256>.png`): EXIF/GPS, ICC, XMP, text chunks and trailing data stay behind. The original is
   deleted right after, whatever the outcome. A refused image ends `rejected` with no file.
4. **OCR**: Tesseract 5.5 (Debian trixie) with `rus+eng+uzb+uzb_cyrl+kaz+kir+tgk` (no Turkmen data exists) in the
   same sandbox (2 GiB, 120 s, one thread). The text is masked with `redact_text` and at most 4,000 characters are
   stored. An OCR failure ends `failed` and deletes the PNG (without OCR text the personal-data check cannot run).
5. **Personal data** (`detect.assess`): a passport/ID machine-readable zone, two identity-document field labels in
   any of the seven languages, or a list of people (≥ 3 masked e-mails, phones, cards, ids or addresses). Then the
   PNG is deleted at once, `contains_personal_data` is set, every kept item carrying the image goes to
   `needs_review`, its incident is capped at `review` for publication, and no LLM ever sees the image.
6. **Vision** (optional, `media.vision_enabled`, off by default): only when both media switches and `llm.enabled`
   are on, no item carrying the image comes from Telegram unless the text gate is open (`telegram_content_allowed`
   with a legal reference), the model is configured and healthy, the daily call cap is not reached and the single
   in-flight lock is free. The model (the regional LLM model, `qwen3.5:9b`) gets a 1024 px copy made in the
   sandbox, base64 in the Ollama `/api/chat` `images` field, with a JSON schema: `image_kind`, `visible_domains`,
   `visible_orgs`, `visible_actors`, `description_uz` (≤ 300). The answer is post-validated against the OCR text
   (domains and organisations must appear in it, actors must be dictionary terms or appear in it, the summary is
   dropped when mostly Cyrillic, naming an unrelated country or carrying a CVE/IP/domain not in the OCR text).
7. **Purge** (`sentinel.media.purge` on the media worker, queued every 15 minutes by `sentinel.regional.media_tick`
   on the `regional` queue only while analysis is on or a file is left): a file whose deadline falls before the
   next run is deleted now (so none outlives `stored_until`, 7 days at most; a legal hold does not extend it), stale
   `processing` rows fail, lost tasks are queued again, and files no row refers to are swept after an hour. The core
   retention purge drops derived rows after 180 days or once no item refers to them.

The API returns only derived fields (`MediaOut`: kind, size, status, masked OCR text, vision fields, the
personal-data flag, whether a quarantined copy exists): no image bytes, URL or path, and no endpoint serves the
quarantine. The OCR text of a personal-data image is returned to `regional:review` only.

### 3.1e Onion listings (M8, stage 6)
Some ransomware groups list their claimed victims only on an onion leak site. Stage 6 reads those **listing pages**
and nothing else, through Tor, under the owner's rules: the owner enters each onion address personally (no address
is ever searched for, guessed, seeded or proposed: onion candidates stay impossible by DB CHECK), reading is
passive (no login, CAPTCHA, form, JavaScript, download or link following, and no contact with actors), and
everything is off by default. Code: `app/regional/darkweb/` (client and isolation check) and
`app/regional/connectors/onion.py`.

1. **Registry.** An `onion` source needs `regional:configure`, a `legal_ref`, `source_type = onion_site` (else 422)
   and runs under publication policy `never` (any other value: 409 `publication_policy_locked`, like
   ransomware.live). Its processing records use `check_type = darkweb_watch`. Before it can be enabled it needs a
   CSS-selector profile (`item_selector` plus `victim_selector` or `title_selector`; 409 `config_incomplete`), and
   the owner names the `group` the site belongs to. Enabling is a regional-registry action only: `PATCH /feeds/{key}`
   refuses it (409 `regional_configure_required`).
2. **Overlap with ransomware.live** (soft): while an enabled `ransomwarelive` source exists, enabling an onion source
   returns `warnings` when that source already reports claims of the same group (an item of it names the group as
   its actor, case-insensitive) or when the onion source names no group (the overlap cannot be checked). The
   Sources page shows them and the audit row stores them. Enabling still proceeds; the rule is "do not read a site
   over Tor that the aggregator covers".
3. **Scheduling.** The scheduler sends onion sources only to `sentinel.darkweb.pull` (queue `darkweb`), which only
   the `darkweb-worker` consumes; `POST /feeds/{key}/run` does the same. A Redis marker `darkweb:queued:<key>` (set
   with NX, TTL = the interval, at least 900 s) and the same Celery `expires` keep at most one pull per source in
   the queue while the worker is stopped; the worker deletes the marker when the task starts. The `regional` pull
   task refuses onion sources and the darkweb task refuses everything else (the task returns `refused` and runs
   nothing).
4. **Client** (`OnionClient`), checks before any socket is opened: the host must be a v3 onion name (56 base32
   characters; v2, other names, IP literals, ports and user-info are refused first); the proxy must be
   `SENTINEL_DARKWEB_PROXY_URL = socks5h://host:port` (set on the darkweb worker only; anywhere else the run fails
   with `TorUnavailable`); only the configured `list_paths` (1–10) are requested (not even robots.txt: the owner's
   list is the whole scope). httpx is built with that one SOCKS transport and `trust_env=False`, so there is no other
   route and no clearnet fallback: if Tor is down, the run fails. `socks5h` puts the onion name into the SOCKS5
   CONNECT request (address type 3) and Tor resolves it; this process never calls `getaddrinfo` (read in the httpx
   0.28.1, httpcore 1.0.9 and socksio 1.0.0 sources, and tested against a local fake SOCKS server with the resolver
   patched). One request per onion host per 10 s (Redis slot, as for web sources); 200 only (redirects are refused,
   never followed); `text/html` only, checked from the headers before the body is read; at most 2 MB, also counted
   after decompression; no cookies kept or sent; 401/403/407/429/451 fail the run (`AccessBlocked`). Errors name a
   listed path by its position, never the host or the path, because they reach `feed_runs.error` and the
   `feed.failed` event.
5. **Parsing** (selectolax/lexbor, text only): script, style, template, iframe, svg, object, embed and noscript are
   dropped and no link attribute (href, src, srcset, action) is ever read. A page whose item selector finds nothing
   but which asks for a password or a CAPTCHA fails the run (`AccessBlocked`); nothing is submitted or solved.
6. **Reports.** Each listing becomes a claim shaped like a ransomware.live report: the title names the group, never
   the victim; the claimed victim goes to `claimed_victim` (masked by the sink, shown under the incident's
   victim-disclosure rule); the listing text is masked with the victim's name replaced by `[claimed victim]`;
   `is_claim` is true; no URL is stored. The pipeline region-scores the claimed victim with the rest of the text
   (a victim domain under `.uz` counts).
7. **Downstream gates.** The LLM gate (`app/regional/llm/gate.py`) keeps onion content from every model with no
   setting that opens it (`classify_note = onion_gate`; rules only); an image linked to an onion item is never
   described by the vision model, and no image URL is taken from an onion page. Incidents with an onion source are
   never published (`publication_never`). The UI marks onion items and incidents with an "Onion" badge and shows
   no link for them.
8. **No onion name reaches a DNS resolver.** RFC 7686 §2: software that does not speak Tor should not look `.onion`
   names up. `app.core.ssrf` refuses them before resolving, so no other component (webhooks, syslog targets, the web
   fetcher, image intake) can leak an onion name to DNS by accident, and `egress-allowlist` never lists onion hosts.
9. **Isolation check.** `make darkweb-check` runs `python -m app.regional.darkweb.check` inside the darkweb worker
   and passes only if a direct TCP connection to 1.1.1.1:443 fails, `example.com` does not resolve, and Tor refuses
   a clearnet CONNECT (`OnionTrafficOnly`). Run it after every start and every network change (STEP_BY_STEP
   Step 18).

### 3.1f Reading Telegram (M8, stage 4)
Public Telegram channels are sources like any other: registered, approved and enabled one by one. Two connectors,
both read-only, both building their observations in `app/regional/telegram/observe.py`, the data-minimisation
boundary (`check_minimal` refuses any field it does not list):

1. **`telegram_web`** (the default): the channel's public web preview `https://t.me/s/<username>`, with no account
   and no session, through `app.regional.fetch` pinned to the one host `t.me` (https, same-host redirects, size cap,
   per-host spacing, robots.txt). `app/regional/telegram/web.py` (selectolax/Lexbor) first removes every element
   that identifies people or measures engagement (author and signature, forwarded-from, replies, views, reactions,
   inline buttons, link previews, comment counters), then reads the message id, date, text, a media flag and, for
   image analysis, up to 4 photo URLs on Telegram's CDN. Cursor `min_id`; the first run pages back to at most 100
   posts or 6 pages; at most 100 posts per run; posts without text are skipped. The selectors were built against
   synthetic fixtures and await one live comparison (BACKLOG RG-13).
2. **`telegram_mtproto`** (optional, per source, for channels whose preview is disabled): Telethon through
   `GuardedTelegramClient` (`app/regional/telegram/client.py`), which checks each request against the read-only
   allowlist in `allowlist.py` before it is sent (§4.5), with the organisation's dedicated account. The owner logs
   it in and out with `make telegram-login` / `make telegram-logout` (`app/regional/telegram/login.py`,
   interactive: nobody else sees the code); api_id/api_hash (integration `telegram_mtproto`) and the session string
   (integration `telegram_session`) are Vault Transit ciphertext, and a missing one fails the run with
   `telegram_not_logged_in`. One client per deployment (process slot plus a Postgres advisory lock), at most 100
   messages above `min_id` per run, flood waits as in §4.5. Media are never downloaded: only a sha256 of each
   attachment's file metadata is kept. Invite links fail with `invite_join_not_implemented` (BACKLOG RG-11).

What is kept from a post: the channel username (from the source config), the message id and date, the masked text
and the message URL `https://t.me/<username>/<id>`, the attachment flag or hashes, and (web preview only) the photo
URLs while image analysis is on. Never read or kept: the sender, the signature, forwards, replies and comments,
reactions, views, members or any list of users. Downstream, Telegram sources are capped at `review` for publication
(§3.1c), and the LLM gate (`app/regional/llm/gate.py`) keeps Telegram text and images from every model unless
`regional_settings.llm.telegram_content_allowed` is true **and** a legal reference is set (both off; switching them
is audited). The UI shows a Telegram badge and the message link.

### 3.1g Overview, item status and alert hooks (M8, stage 7)
- **Overview.** `GET /regional/overview` (`regional:read`, read-only) counts the incidents with activity
  (`last_seen_at`) in the last 7 and 30 days, by country (plus "no country" for global incidents), category and
  severity, leaving out incidents reviewed as irrelevant (as the incident feed does), and reports the pipeline
  switches as stored: LLM, image analysis, vision, publishing, and the numbers of enabled Telegram and onion
  sources. These are settings, not worker health: the API cannot see whether a compose profile is running. The
  page `/regional/overview` adds source health from `GET /regional/sources` (status counts, failing sources and
  missing keys).
- **Item status.** When a `post` or an `update` is sent, the incident's `relevant` items become `published` and
  each emits `regional.item_published` (ids only: item, incident, publication). This runs in a savepoint after the
  send, so a failure there is logged and leaves the publication `sent` (it is never sent twice) and the items
  `relevant`. Digests mark nothing (a digest may cut lines), and items in review are never marked.
- **Alert hooks.** `feed.failed` is emitted for regional sources as for the intel feeds, and its `feed.source_key`
  condition field is free text (`eq`, `in`, `starts_with`, `contains`, case-insensitive), so an alert rule can name
  a regional source; rules written for the old enum stay valid. `regional.asset_match` (§3.1b) is the other Module 8
  alert event.

### 3.2 Breach exposure (M2)
1. Beat enqueues `exposure.check_domains` daily.
2. For each asset with `type='domain'`, `monitor_hibp=true` and `verified_at IS NOT NULL`, the worker writes a processing record (basis `legitimate_interests`, purpose "detect compromised employee credentials").
3. It calls `GET https://haveibeenpwned.com/api/v3/breacheddomain/{domain}` with `hibp-api-key` and a `user-agent`. The response is `{alias: [breach names]}`; breach metadata comes from a cached `/api/v3/breaches` catalog.
4. For each (alias@domain, breach) it computes an HMAC and looks it up; new pairs become `exposures` rows holding the AES-GCM-encrypted email, the HMAC and a masked form. It emits `exposure.detected`.
5. The rule engine raises an alert. The analyst triages and runs `request_reset`, which calls a reset provider (Keycloak admin API, Entra ID, Okta or an ITSM webhook). The state machine ends at `closed`, and every transition is audited.

### 3.3 Alerting (M7)
1. An outbox event reaches the rule engine, which evaluates enabled rules for that event type: a JSON condition tree over a whitelisted field registry, no `eval`.
2. The engine computes the risk score and severity (§5) and stores the breakdown on the alert.
3. Fingerprint = `sha256(rule_id | entity key)`. If an open alert has the same fingerprint inside the dedup window, it increments `occurrences` and `last_seen_at` instead of creating a new alert.
4. Each channel gets a `notifications` row and a `notify.deliver` task: exponential backoff, max 6 attempts, then `dead`.
5. `alert.created` is published on Redis pub/sub and streamed to dashboards over SSE.

### 3.4 Reports
Beat runs `reports.generate(definition)`. It queries aggregates (default templates carry no personal data), renders CSV (formula-injection-safe) or PDF (ReportLab), and stores the file with its SHA-256. The notification carries an authenticated download link; attachments are opt-in.

### 3.5 Analyst access
1. The browser goes to `/api/auth/login`, which redirects to the IdP (code + PKCE, `state`, `nonce`).
2. `/api/auth/callback` validates the ID token: `iss`, `aud`, `exp`, `nonce`, alg allowlist, JWKS with rotation.
3. It checks MFA (`amr` ∩ {`mfa`,`otp`,`hwk`,`swk`} non-empty, or `acr` in the configured set) and maps role claims to Admin/Analyst/Viewer.
4. It creates a server-side session in Redis: random 256-bit id, cookie `__Host-sentinel_session` (HttpOnly, Secure, SameSite=Lax, Path=/). Idle timeout is 30 min, absolute timeout 8 h, and the session id rotates at login.
5. It issues a CSRF token for unsafe methods (double-submit header + Origin check).

Machine clients (SIEM/SOAR) use OIDC client-credentials bearer tokens validated against JWKS. Their role is `service-reader` (read alerts/IOCs, STIX export) unless explicitly granted more.

## 4. Security architecture

### 4.1 Access control
Permissions are code-defined, reviewed in PRs, and enforced by a dependency on every route. A test enumerates all routes and fails if one lacks a declared permission.

| Permission | Admin | Analyst | Viewer | service-reader |
|---|:-:|:-:|:-:|:-:|
| iocs:read, vulns:read, alerts:read, reports:read, feeds:read, assets:read, attack:read | ✓ | ✓ | ✓ | iocs, alerts only |
| iocs:write (tags, status), allowlist:write | ✓ | ✓ | | |
| feeds:run (manual pull) | ✓ | ✓ | | |
| feeds:configure, integrations:write (secrets) | ✓ | | | |
| exposures:read (masked) | ✓ | ✓ | ✓ | |
| exposures:read_pii (full email) | ✓ | ✓ | | |
| exposures:read_sensitive (sensitive breaches) | ✓ | | | |
| exposures:workflow, exposures:reset (single) | ✓ | ✓ | | |
| exposures:reset_bulk, exposures:accept_risk | ✓ | | | |
| alerts:write (ack, assign, resolve) | ✓ | ✓ | | |
| rules:write, reports:write | ✓ | ✓ | | |
| channels:write, assets:write, retention:write | ✓ | | | |
| audit:read, audit:verify | ✓ | | | |
| iocs:export (STIX/CSV) | ✓ | ✓ | | ✓ |
| regional:read (registry, dictionary, masked items, settings) | ✓ | ✓ | ✓ | |
| regional:review (stage 2+), regional:dictionary | ✓ | ✓ | | |
| regional:configure (sources, candidates, module settings) | ✓ | | | |

### 4.2 Audit log
- `audit_log` is insert-only. The app DB role has INSERT and SELECT only. BEFORE UPDATE/DELETE and BEFORE TRUNCATE triggers raise an exception.
- A trigger computes `hash = sha256(prev_hash || canonical(row))` under a transaction advisory lock, so the chain is linear even with concurrent writers.
- `/api/v1/audit/verify` walks the chain. A daily anchor (head hash + count) is written to the report store (Object Lock) and sent to the SIEM, so even a DB-superuser rewrite is detectable.
- Audited: login success and failure, MFA denials, logout, every state-changing call, integration/secret changes (never the values), exports and downloads, manual checks, rule and channel changes, role changes observed at login.

### 4.3 Secrets and cryptography
- Infra secrets (DB credentials, OIDC client secret, HMAC key) come from Vault KV through the Vault Agent injector or External Secrets Operator. Dev uses `.env`, which is git-ignored. The app refuses to start in `production` with dev crypto or default secrets.
- Integration API keys (NVD, abuse.ch, OTX, HIBP, Slack webhook URL, SMTP password, HEC token) are write-only through the API. Postgres stores them as Vault Transit ciphertext (`vault:vN:…`); plaintext exists only in task memory. Rotation uses Transit key versions plus a `rewrap` job. Dev and test use a local AES-256-GCM provider (`local:v1:…`).
- Employee emails in exposures are encrypted with AES-256-GCM. Lookups use an HMAC-SHA256 blind index with a separate key; the UI shows the masked form unless the caller has `exposures:read_pii`.
- In prod, TLS covers PG, Redis, OpenSearch and Vault inside the cluster.

### 4.4 Application security baseline (OWASP ASVS 4.0.3 Level 2)
- Input: Pydantic v2 models with length, regex and enum constraints; pagination caps; JSON bodies only, 1 MiB limit.
- Output: React escaping. HIBP breach descriptions (HTML) are sanitized server-side with an allowlist (`nh3`) before display.
- CSRF: SameSite cookie + `X-CSRF-Token` double-submit + Origin/Referer check on unsafe methods.
- Headers: nonce-based CSP with no inline script, HSTS, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `frame-ancestors 'none'`.
- Rate limits: Redis buckets per session and per IP, e.g. login 10/min, write 60/min, read 300/min, export 5/min. Exceeding one returns 429 with `Retry-After`.
- SSRF: webhook and SIEM destinations are validated at save time and at send time (resolve DNS; block private, loopback, link-local and metadata ranges unless an admin allowlists them). HTTPS only unless explicitly flagged for an internal SIEM; redirects are not followed.
- CSV injection: cells starting with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'`.
- Errors: generic messages with a correlation id, no stack traces. Structured JSON logs with secret/PII scrubbing.
- Supply chain: pinned lockfiles, `pip-audit`/`npm audit`, Bandit + Semgrep, Trivy image scan, CycloneDX SBOM. Images are non-root with a read-only root filesystem and all capabilities dropped.

### 4.5 Network
- NetworkPolicies are default-deny, then: ingress→web/api, web→api, api/workers→PG/Redis/OpenSearch/Vault, workers→egress proxy only, beat→Redis, and DNS (`allow-dns`) for every pod except `darkweb-worker` and `tor`.
- Egress allowlist: `services.nvd.nist.gov`, `www.cisa.gov`, `urlhaus-api.abuse.ch`, `mb-api.abuse.ch`, `threatfox-api.abuse.ch`, `otx.alienvault.com`, `haveibeenpwned.com`, `raw.githubusercontent.com` (ATT&CK bundle), `hooks.slack.com`, plus configured SMTP/SIEM/webhook hosts.
- Module 8: `regional-worker` (queue `regional`) may reach the data stores, DNS and the egress proxy only. Its FQDNs are generated, not hand-kept: `python -m app.cli egress-allowlist` prints the sorted hosts of the **enabled** regional sources (config URL hosts plus `allowed_hosts`) and the fixed API host of an API connector (`api.gdeltproject.org`, `api-pro.ransomware.live`) only while an enabled source uses that connector (least privilege). Regenerate the Squid list after enabling or editing a source; a host missing from it makes that source's runs fail cleanly. A local LLM endpoint, if used in Kubernetes, needs its own egress rule (commented example in `overlays/prod/kustomization.yaml`).
- Image analysis (Module 8, Stage 5): `media-worker` (queue `media`) may reach the data stores, DNS and the egress proxy only, like `regional-worker`. Its image hosts are the enabled sources' hosts (already in the generated allowlist) plus Telegram's CDN `cdn1.telesco.pe` … `cdn5.telesco.pe`, which `egress-allowlist` adds only while image analysis is on and an enabled `telegram_web` source exists. In Docker Compose it sits on `data` and on its own `media-egress` network (outbound internet, nothing else on it); the decoder and Tesseract children get no environment secrets.
- Tor (Module 8, Stage 6). The onion path never uses the egress proxy (the FQDN proxy cannot carry Tor, and onion hosts are never listed: `egress-allowlist` prints a comment instead). Docker Compose (profile `darkweb`): `darkweb-worker` sits on the new `internal: true` network `darkweb` with `tor`, plus `data`; it has no `app` network, so it has no internet, api, Keycloak or Mailpit. `tor` sits on `darkweb` and on its own `tor-egress` network (the only one with outbound internet). Docker does not forward DNS on internal-only networks (Docker 26.0 and later, CVE-2024-29018), so the worker cannot resolve public names either. Kubernetes: `darkweb-worker-egress` allows tor:9050, PostgreSQL:5432 and Redis:6379 only; the pod label `sentinelcti.io/no-dns: "true"` takes it out of `allow-dns`, and `dnsPolicy: None` with nameserver 127.0.0.1 makes every lookup fail at once; it finds tor through the service variables `TOR_SERVICE_HOST`/`TOR_SERVICE_PORT` (the Service must exist before the pod starts). `tor-ingress` accepts the darkweb worker only; `tor-egress-internet` allows any TCP port to public IPv4 and IPv6 addresses (RFC 1918, link-local, CGNAT, loopback and ULA excluded). The `tor` pod has no DNS either (RG-06c, Stage 7): the same label takes it out of `allow-dns`, and `dnsPolicy: None` with nameserver 127.0.0.1 makes a lookup fail at once. Its torrc is client-only and names no host; Tor's directory authorities and fallback directories are compiled in as IP addresses (torrc(5) of the packaged 0.4.9.15), so bootstrapping needs no lookup. That was checked against the documentation, not observed: Tor was never started here, so the first start must show "Bootstrapped 100%" in the tor log (STEP_BY_STEP, Module 8 operator checklist). The dev overlay builds the worker's data-store URLs from service variables; the prod overlay maps the managed hosts with `hostAliases` (placeholders).
- Telegram Bot API (Module 8, Stage 3): `api.telegram.org` is added to the generated allowlist only while an enabled `telegram` notification channel exists. The `regional` queue (publication) and the `notify` queue (alerts through a `telegram` channel) both reach it through the egress proxy.
- Telegram (Module 8, Stage 4). `telegram_web` reads `https://t.me/s/<username>` through the egress proxy like any web source: `t.me` is added to the generated allowlist only while an enabled `telegram_web` source exists. `telegram_mtproto` speaks MTProto (TCP, not HTTP), which the FQDN proxy cannot carry; `egress-allowlist` prints a comment saying so. In Docker Compose the worker reaches Telegram's data centres directly (the compose stack has no egress enforcement). In Kubernetes run it as a separate `telegram-reader` deployment whose NetworkPolicy allows only Telegram's published ranges (https://core.telegram.org/resources/cidr.txt, copied 2026-12-02); `base/networkpolicies.yaml` ends with a commented example. The ranges change, so re-check them before applying (BACKLOG RG-12).
- Telegram reading guards (`app/regional/telegram`): the client (`GuardedTelegramClient`, Telethon) checks every request against a read-only allowlist before it is sent (`contacts.ResolveUsername`, `channels.GetChannels`, `channels.GetFullChannel`, `messages.GetHistory` on a channel peer, `channels.GetMessages`; the `login` mode adds `auth.SendCode`, `auth.SignIn`, `account.GetPassword`, `auth.CheckPassword`, `auth.LogOut` and `users.GetUsers([self])`). Anything else, including joins, sending, reading participants or contacts, raises `ForbiddenTelegramMethod`. Updates are off (`receive_updates=False`), one client per process plus a Postgres advisory lock (one client per deployment), at most 100 messages per run from the `min_id` cursor, minimum interval 900 s. A flood wait of up to 60 s is slept; a longer one fails the run with `telegram_flood_wait` and sets `feed_sources.next_run_at` so the scheduler skips the source until then. The api_id/api_hash (integration `telegram_mtproto`) and the session string (integration `telegram_session`) are Vault-encrypted and are scrubbed from every error. Invite links are refused (`invite_join_not_implemented`): the reader never joins anything.

## 5. Scoring models

### 5.1 IOC confidence (0–100)
Each source *s* has reliability *r_s* (Admiralty A 1.0, B 0.85, C 0.7, D 0.5, E 0.3, F 0.5) and a per-item confidence *c_s* (feed-provided, else the source default).

```
P          = 1 − Π_s (1 − r_s · c_s / 100)          # noisy-OR: corroboration raises confidence
decay      = 0.5 ^ (days_since_last_seen / half_life(type))
confidence = round(100 · P · decay)
```
Example: URLhaus (r 0.9, c 80) + ThreatFox (r 0.8, c 75), both seen today → 1 − 0.28 × 0.40 = 0.888 → **89**.
Confidence is recomputed on every sighting and by a nightly job.

### 5.2 TTL
| Type | TTL | Half-life |
|---|---|---|
| ipv4, ipv6 | 14 d | 7 d |
| domain | 60 d | 30 d |
| url | 30 d | 15 d |
| md5, sha1, sha256 | 365 d | 180 d |

`expires_at = last_seen + TTL`. Sources can override it; for example, a URLhaus URL reported offline gets 7 d. Expired IOCs flip to `expired`, stay searchable, and are purged by retention.

### 5.3 Alert risk score and severity
```
base         = 10 × CVSS base score        # v4.0 → v3.1 → v3.0; unknown → 5.0
asset_factor = 0.6 + 0.1 × criticality     # 1 → 0.7 … 5 → 1.1; no asset → 0.9
bonus        = +15 if in CISA KEV, +5 if known ransomware use
risk         = clamp(round(base × asset_factor + bonus), 0, 100)
severity     = critical ≥ 90 · high ≥ 70 · medium ≥ 40 · low ≥ 15 · info
```
Non-CVE events use a different base:
- IOC↔asset match: the IOC confidence, +10 for C2/botnet threat types.
- Exposure: stealer-log breach 85, passwords 75, other credentials or security Q&A 60, email only 30.
- Feed failure: 30.

Every alert stores `score_breakdown` so analysts can see why it scored as it did.

| Case | Calculation | Result |
|---|---|---|
| CVE-2024-3400 (CVSS 10.0, KEV) on a criticality-5 firewall | 100 × 1.1 + 15 | 100 critical |
| CVSS 9.8, KEV, criticality 3 | 98 × 0.9 + 15 | 100 critical |
| CVSS 7.5, not KEV, criticality 2 | 75 × 0.8 | 60 medium |
| CVSS 5.3, not KEV, criticality 1 | 53 × 0.7 | 37 low |

### 5.4 MITRE ATT&CK tagging
Tags are technique ids (`T1566`, `T1566.001`) validated against `attack_techniques`, synced weekly from MITRE's enterprise-attack STIX bundle. They come from three sources:
- OTX pulse `attack_ids`.
- Heuristic defaults, stored with `source: heuristic`:
  - botnet_cc → T1071
  - payload_delivery / malware_download → T1105, T1204
  - phishing → T1566
  - KEV CVE on an internet-facing asset → T1190
  - credential exposure → T1078, T1589.001
- Tags added by rule actions.

## 6. Deployment
- Dev: `docker compose up` runs api, worker (every queue but `media` and `darkweb`; `regional` included), beat, web, postgres, redis, opensearch, Keycloak (realm import with Admin/Analyst/Viewer roles and OTP required), Vault (dev mode, in memory: a restart creates new Transit keys, so `make up` stores the `.env` keys again and anything else, such as the Telegram reader session, is redone; an init script enables Transit), and Mailpit as an SMTP sink.
  - Compose profile `llm` adds `ollama-proxy` (see 3.1b); without it `SENTINEL_REGIONAL_LLM_URL` stays empty and the regional pipeline classifies with rules only.
  - Compose profile `media` adds `media-worker` (see 3.1d): `docker compose --profile media up -d`. Without it nothing consumes the `media` queue; the media tick then queues nothing while image analysis is off.
  - Compose profile `darkweb` adds `tor` and `darkweb-worker` (see 3.1e): `docker compose --profile darkweb up -d`, then `make darkweb-check`. Without it nothing consumes the `darkweb` queue, and an onion source waits with at most one queued pull.
  - A profile only starts containers: every Module 8 switch stays off until an admin turns it on (STEP_BY_STEP, Module 8 operator checklist; operations in deploy/README.md).
- Kubernetes: Kustomize `base` + `overlays/{dev,prod}`.
  - Deployments: web, api, worker (per queue), regional-worker (queue `regional`, 1 replica), media-worker (queue `media`, image `sentinelcti/media-worker` from the Dockerfile target `media-worker`, a `sentinel-media` RWO volume, replicas 0 until image analysis is enabled, `Recreate`), tor (image `sentinelcti/tor` from `deploy/tor`, no DNS, replicas 0) and darkweb-worker (queue `darkweb`, no DNS, replicas 0; scale tor first), and beat (1 replica, `Recreate` strategy).
  - Also: Services, Ingress, NetworkPolicies, PDBs, HPAs, ServiceAccounts for Vault k8s auth, ExternalSecrets.
  - Pod security: `runAsNonRoot`, `readOnlyRootFilesystem`, drop ALL capabilities, `seccompProfile: RuntimeDefault`.
  - Stateful dependencies are expected as managed or operator-run services; the dev overlay runs them in-cluster.
- CI (GitHub Actions), in order:
  1. ruff, mypy, pytest (PG + Redis service containers); `backend-ocr`: the real-Tesseract OCR tests with the seven language packs
  2. web lint, type-check, tests, build
  3. Bandit, Semgrep, pip-audit, npm audit
  4. image build (backend, media-worker, tor, web; the tor image is built and scanned, never started), Trivy, CycloneDX SBOM
  5. kubeconform on rendered manifests

## 7. Key decisions
1. **Postgres is the source of truth; OpenSearch is a derived index.** This avoids dual-write inconsistency, the outbox makes indexing replayable, and a search outage loses no data. Rejected alternative: OpenSearch as primary (weak transactions, harder audit and retention).
2. **STIX 2.1 as the canonical object model, with relational projections for querying.** STIX gives interop with MISP, TAXII and SIEMs; the columns give fast filters and joins.
3. **BFF with server-side sessions instead of tokens in the browser.** No token theft via XSS, simpler CSP, matches ASVS V3.
4. **Deterministic IOC ids (UUIDv5) and upserts.** Ingestion is idempotent and concurrent without locks, and dedupe happens by construction.
5. **Insert-only, hash-chained audit log in Postgres, with external anchors.** Tamper-evident without extra infrastructure; WORM storage for long-term retention.
6. **Envelope encryption through Vault Transit, not DB-held keys.** Keys never touch the database; rotation and rewrap are built in, and Vault audits key use.
7. **Transactional outbox for domain events.** An event exists if and only if its data change committed; consumers are idempotent (at-least-once delivery).
8. **Single tenant.** The brief is one organization; RLS-based tenancy can be added later.
9. **Local LLM for regional classification, rules as the floor.** The owner chose a local model (Ollama on the host) over a hosted API: no cross-border transfer of collected text, no per-token cost, and the pipeline stays correct without it (rules + template summary). The model only refines; its output is post-validated against the input. A paid fallback (OpenRouter) is undecided (BACKLOG).
10. **Images are analysed in a separate, sandboxed worker and kept only as derived text.** Untrusted image parsers are a classic exploit surface, so decoding and OCR run only in the opt-in `media-worker`, in rlimited child processes without secrets, on a metadata-free re-encoded copy; the quarantine is never served and is deleted within 7 days. Rejected alternative: decoding in the regional worker (shares its secrets and network) or showing thumbnails in the UI (would serve third-party images and the personal data they may show).
11. **Onion listings through a dedicated Tor-only worker.** The `darkweb-worker` has no route but Tor (no internet network, no DNS, policies to tor and the data stores only) and Tor itself refuses clearnet destinations (`OnionTrafficOnly`), so a bug in the reader cannot reach the internet directly or leak a name to DNS. Rejected alternatives: Tor as a proxy for the regional worker (it would share that worker's secrets and egress), or a headless browser (runs the site's JavaScript).

## 8. Non-functional targets (MVP)
- 1M active IOCs, 50k new per day. NVD changes within 2 h of publication, KEV within 6 h.
- API p95 < 300 ms for list/search and < 150 ms for detail views.
- Event to Slack p95 < 60 s.
- Availability 99.5 % (single region). RPO 15 min (PG PITR), RTO 4 h.
- Backups: PG daily full + WAL. OpenSearch is rebuilt from PG. Vault raft snapshots.
