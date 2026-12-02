# SentinelCTI deployment runbook

## Dev stack (docker compose)

```sh
make gen-env      # .env from .env.example with random secrets (git-ignored, mode 600)
make up           # build, start, wait until healthy (timeout 300 s), then `make bootstrap`
make e2e          # scripted OIDC code+PKCE+TOTP login, RBAC, Vault ciphertext checks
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
4. Deployments: api, web, worker, beat. **Exactly one beat** (1 replica, `Recreate`): its schedule is the merge of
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
`worker-egress-smtp-syslog` allows them per destination; replace the RFC 5737 placeholder CIDRs.

### Supply chain (TM-19)

CI pins actions by commit SHA, installs CLI tools with sha256 verification, runs Bandit, Semgrep, pip-audit,
npm audit, Trivy (fixable CRITICAL/HIGH fail the build) and publishes CycloneDX SBOMs. Base images are pinned by
digest in the Dockerfiles. **Gap:** no cosign signing, SLSA provenance or signature-enforcing admission policy.
