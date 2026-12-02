# SentinelCTI deployment runbook

## Dev stack (docker compose)

```sh
make gen-env      # .env from .env.example with random secrets (git-ignored, mode 600)
make up           # build, start, wait until healthy (timeout 300 s), then `make bootstrap`
make e2e          # scripted OIDC code+PKCE+TOTP login, RBAC, Vault ciphertext, Module 8 pages
make down         # stop (keeps volumes)        make clean   # stop and delete volumes
```

- Host ports (127.0.0.1 only): 8088 edge proxy (`/api` -> api, `/` -> web), 8080 Keycloak, 8025 Mailpit.
- All services use `restart: "no"`: the stack never auto-starts with the Docker daemon.
- Demo users `admin`, `analyst`, `viewer` (passwords and base32 TOTP seeds in `.env`; `make totp USER=analyst`
  prints the current code). Keycloak admin console: user `KEYCLOAK_ADMIN_USER` in the master realm.
- **Web service:** `make up` starts `web` only when `frontend/package.json` exists (override with `WEB=1` or
  `WEB=0`; `E2E_WEB=0 make e2e` skips the web checks). Without it the proxy still serves `/api` and returns 502
  for `/`. The image bakes the `/api/*` rewrite target at build time: build arg `SENTINEL_API_ORIGIN`
  (default `http://api:8000`, right for compose and for the api Service in Kubernetes). The edge proxy adds no
  CSP; the app sets a per-request nonce CSP in its middleware.
- Data stores sit on an internal network without egress; only the proxy, Keycloak and Mailpit publish ports.
- **Vault is in dev mode (in memory).** After `make down`, `docker compose stop` or a reboot it has new Transit keys
  and every earlier secret is unreadable. `make up` stores the `.env` keys again (`load-secrets` result
  `replaced`); re-enter keys set on the Integrations page, re-enable the regional feed channel, and run
  `make telegram-login` again (docs/STEP_BY_STEP.md Step 12). Production needs a persistent Vault (BACKLOG RG-17).

## MFA with Keycloak

The API accepts a login only if the ID token has an `amr` value in `SENTINEL_MFA_AMR_VALUES` (default
`mfa, otp, totp, hwk, swk, webauthn`) or an `acr` in `SENTINEL_MFA_ACR_VALUES`. The realm
(`keycloak/realm-sentinel.json`) produces `amr: ["pwd", "otp"]`:

1. Browser flow `sentinel browser`: cookie, or username/password **then OTP form, both REQUIRED** (OTP for every
   user; users without a credential must enrol).
2. Each execution has an authenticator config with `default.reference.value` (`pwd`, `otp`) and
   `default.reference.maxAge` = 28800 s. Without `maxAge` Keycloak drops the reference (default 0 s).
3. Client `sentinel-web` has the `oidc-amr-mapper` protocol mapper (ID and access token) and a realm-role mapper
   that puts `realm_access.roles` into the ID token (`SENTINEL_OIDC_ROLE_CLAIM` default).

App settings this relies on: `SENTINEL_MFA_REQUIRED=true` and the default `SENTINEL_MFA_AMR_VALUES`;
`SENTINEL_MFA_ACR_VALUES` stays empty. Behind a split-horizon IdP set `SENTINEL_OIDC_ISSUER` (browser URL),
`SENTINEL_OIDC_DISCOVERY_URL` and `SENTINEL_OIDC_BACKCHANNEL_BASE_URL` to the internal URL **including the realm
path** (`http://keycloak:8080/realms/sentinel`): the app swaps the issuer prefix for it.

## Kubernetes

```sh
make k8s-render     # out/k8s/{dev,prod}.yaml
make k8s-validate   # kubeconform -strict, Kubernetes 1.31.0
```

Deploy order (Argo CD runs `migrate` as PreSync and `bootstrap` as PostSync hooks):

1. Vault: `deploy/vault/k8s-auth.sh` (Transit keys, policy `sentinel-app`, Kubernetes auth roles).
   Dev overlay: `scripts/k8s-dev-secrets.sh` creates random Secrets; the `vault-init` Job configures vault-dev.
2. Secrets: prod uses External Secrets from Vault KV `secret/sentinelcti/{app,migrations,integrations}`.
3. `migrate` Job: `alembic upgrade head` and the seed, both as the schema owner
   (`SENTINEL_MIGRATIONS_DATABASE_URL`). The app role `sentinel_app` must exist before it runs; its grants come
   from the baseline migration.
4. Deployments: api, web, worker, regional-worker, beat; media-worker, tor and darkweb-worker at replicas 0
   (Module 8, below). **Exactly one beat** (1 replica, `Recreate`): its schedule is the merge of
   every `app/<pkg>/tasks.py` `BEAT_SCHEDULE`.
5. `bootstrap` Job (also `make bootstrap` in compose):
   - `python -m app.cli load-secrets` stores NVD/abuse.ch/OTX/HIBP/MISP keys (from Secret
     `sentinel-integration-keys` / `.env`) as Vault-encrypted integration secrets; empty keys are skipped.
     Keys can also be entered later through `PUT /api/v1/integrations/{name}`.
   - queues `sentinel.feeds.attack_sync` once, otherwise the ATT&CK catalogue stays empty until the weekly run
     (Sunday 04:15 UTC) and IOC technique ids are checked against an empty catalogue.
     The sync peaks at about 280 MB; the worker limit is 1.5 GiB (compose: 1 GiB).

### Network (TM-21)

Default-deny NetworkPolicies, then: ingress-nginx -> web/api, web -> api, api/worker/beat/jobs -> Postgres,
Redis, OpenSearch, Vault; api/worker -> egress proxy (`SENTINEL_OUTBOUND_PROXY_URL`, plus `HTTPS_PROXY` and
`NO_PROXY` for the IdP client). SMTP (587/465) and syslog CEF (6514/514) cannot use an HTTP proxy: policy
`worker-egress-smtp-syslog` allows them per destination; replace the RFC 5737 placeholder CIDRs. Module 8:
`regional-worker` and `media-worker` like the worker; `darkweb-worker` -> tor:9050 and the data stores only;
`tor` -> public internet; neither of the last two has DNS (see Module 8 below).

### Supply chain (TM-19)

CI pins actions by commit SHA, installs CLI tools with sha256 verification, runs Bandit, Semgrep, pip-audit,
npm audit, Trivy (fixable CRITICAL/HIGH fail the build) and publishes CycloneDX SBOMs. Base images are pinned by
digest in the Dockerfiles. **Gap:** no cosign signing, SLSA provenance or signature-enforcing admission policy.

## Module 8 (Central Asia threat feed)

Module 8 reads only published threat information, from the admin-approved registry; it never scans, probes or
logs into third-party assets and never contacts actors. Everything that collects, analyses or discloses is off
after installation. The order in which an operator switches things on, with the default of each step, is the
"Module 8 operator checklist" in `docs/STEP_BY_STEP.md`; this section covers the deployment side. Design:
`docs/ARCHITECTURE.md` §3.1a–§3.1g, §4.5 and §6.

### Compose profiles

`make up` starts none of these. Each profile only starts containers; the matching switch in Regional → Regional
settings stays off until an admin turns it on.

| Profile | Services | Start | What it needs |
|---|---|---|---|
| (none) | `worker` also consumes the `regional` queue | `make up` | Sources stay disabled until approved and enabled |
| `llm` | `ollama-proxy` | `docker compose --profile llm up -d` | Ollama on the host with `qwen3.5:9b` pulled by the host's operator; `SENTINEL_REGIONAL_LLM_URL=http://host.docker.internal:11434` in `.env` |
| `media` | `media-worker` (queue `media`; the only image with Tesseract; volume `media`; networks `data` and its own `media-egress`; 3 GiB limit) | `docker compose --profile media up -d` | The image-analysis switch |
| `darkweb` | `tor` and `darkweb-worker` (queue `darkweb`; networks `darkweb` (internal) and `data`; no internet, no DNS) | `docker compose --profile darkweb up -d`, then `make darkweb-check` | An owner-entered onion source with its legal reference |

Stop one with `docker compose --profile <name> stop <services>`; queued work waits or expires (the darkweb queue
holds at most one pull per source).

### ollama-proxy (profile `llm`)

`app/regional/llm/gateway.py` runs on the host network, bound to `${OLLAMA_PROXY_BIND:-172.17.0.1}:11434`, and
forwards only `POST /api/chat`, `GET /api/tags` and `GET /api/version` to the host's Ollama at `127.0.0.1:11434`
(everything else gets 403, so no container can pull, create, delete or push a model). It caps bodies at 6 MB,
forwards no header but `Content-Type`, drops query strings and streams the answers. The workers reach it as
`host.docker.internal:11434` (`extra_hosts: host-gateway`). Ollama itself is not reconfigured, and the stack never
pulls a model. Check it with `sc "$API/api/v1/regional/llm/status"` (admin). In Kubernetes there is no proxy
container: a local LLM endpoint needs its own egress rule (commented example in
`deploy/k8s/overlays/prod/kustomization.yaml`).

### Egress allowlist

Regional hosts are generated, not hand-kept: `python -m app.cli egress-allowlist` prints the hosts of the
**enabled** regional sources, the API hosts in use (`api.gdeltproject.org`, `api-pro.ransomware.live`),
`api.telegram.org` while an enabled `telegram` channel exists, `t.me` while an enabled `telegram_web` source
exists, and `cdn1.telesco.pe` … `cdn5.telesco.pe` while image analysis is on. Rerun it after every enable or edit
and load the list into the egress proxy. It never lists onion hosts, and it says that MTProto cannot use the
proxy.

### Telegram operations

- **Publishing bot.** Put `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHANNEL_ID` in `.env` and run `make load-secrets`: it
  creates the **disabled** notification channel "Telegram regional feed" with the token Vault-encrypted. Enable it
  under Channels (the bot is checked with `getMe`, `getChat`, `getChatMember`). `make regional-smoke CONFIRM=yes`
  sends one test post and is for the owner's consent only. Publishing itself is a separate switch in Regional
  settings (off).
- **Reading, web preview** (`telegram_web`): no account; `t.me` goes through the egress proxy like any web source.
- **Reading, MTProto** (`telegram_mtproto`, optional): put `TELEGRAM_API_ID` and `TELEGRAM_API_HASH` in `.env`,
  `make load-secrets`, then `make telegram-login` (interactive, on the host: a one-off worker container with a TTY;
  the number, code and 2FA password are typed by the owner and never stored). `make telegram-logout` ends the
  session on Telegram and deletes it. On the dev stack the session does not survive a restart (Vault dev mode,
  above): log in again and end the old session in a Telegram app (Settings → Devices). MTProto is TCP, not HTTP: in Compose the worker reaches Telegram directly
  (Compose has no egress enforcement); in Kubernetes it needs a separate `telegram-reader` with a policy for
  Telegram's published ranges, which is not built yet (BACKLOG RG-12, commented example at the end of
  `deploy/k8s/base/networkpolicies.yaml`). Until then use `telegram_web` in Kubernetes.

### Image analysis operations (profile `media`)

Start the profile, then switch "Analyse attached images" on in Regional settings. Files live in the quarantine
volume (Compose `media`, Kubernetes PVC `sentinel-media`, ReadWriteOnce, so one replica) for at most 7 days; the
media worker deletes each one before its deadline (every 15 minutes, queued by `sentinel.regional.media_tick`) and
sweeps files no row refers to. Nothing serves an image. Kubernetes: build the target
(`docker build --target media-worker -t <registry>/sentinelcti/media-worker:<tag> backend`), pin it in the overlay,
regenerate the egress allowlist, then `kubectl -n sentinelcti scale deployment/media-worker --replicas=1`.

### Onion operations (profile `darkweb`)

- Compose: `docker compose --profile darkweb up -d`; wait for `Bootstrapped 100%` in
  `docker compose --profile darkweb logs tor`; then `make darkweb-check` must print three PASS (no direct TCP, no
  DNS, Tor refuses a clearnet host). Run the check after every start and every network change. It needs Docker
  26.0 or later (older versions forward DNS from internal networks, CVE-2024-29018).
- Kubernetes: both deployments start at replicas 0. Build and pin the tor image
  (`docker build -t <registry>/sentinelcti/tor:<tag> deploy/tor`), then scale tor first and the worker second:
  `kubectl -n sentinelcti scale deployment/tor --replicas=1`, check `kubectl -n sentinelcti logs deploy/tor` for
  `Bootstrapped 100%`, `kubectl -n sentinelcti scale deployment/darkweb-worker --replicas=1`, and
  `kubectl -n sentinelcti exec deploy/darkweb-worker -- python -m app.regional.darkweb.check`. Neither pod has DNS
  (label `sentinelcti.io/no-dns: "true"`, `dnsPolicy: None`): the worker finds tor and the data stores through
  service variables (dev) or `hostAliases` (prod: replace the placeholders in `overlays/prod/darkweb-patch.yaml`).
  Tor needs no DNS to bootstrap (its directory authorities are compiled in as IP addresses); this has not been
  observed on a cluster yet, so if tor never reaches `Bootstrapped 100%`, give the tor pod DNS back (remove its
  label and `dnsPolicy`), never the worker.
- Turning it off: disable the onion sources, then stop the profile (Kubernetes: scale both to 0).

### End-to-end check

`make e2e` includes a Module 8 step (read-only GETs as the analyst: the regional API answers, the admin-only
status endpoints refuse, every regional page loads). It switches nothing on and contacts no third party.
`E2E_REGIONAL=0 make e2e` skips it.
