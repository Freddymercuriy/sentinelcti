#!/bin/sh
# Production Vault configuration for SentinelCTI on Kubernetes (run once by a Vault operator, not by the app).
#   - Transit keys (derived, non-exportable) and the sentinel-app policy (policy-sentinel-app.hcl)
#   - Kubernetes auth role "sentinel-app": the api/worker/beat/jobs ServiceAccounts log in with their projected,
#     audience-bound token (audience "vault", path /var/run/secrets/vault/token -> SENTINEL_VAULT_K8S_ROLE)
#   - role "sentinelcti-eso" for External Secrets Operator: read-only KV v2 at secret/sentinelcti/*
# Env: VAULT_ADDR, VAULT_TOKEN (operator), K8S_HOST (API server URL reachable from Vault), NAMESPACE.
set -eu
: "${VAULT_ADDR:?}" "${VAULT_TOKEN:?}" "${K8S_HOST:?}"
ns=${NAMESPACE:-sentinelcti}
here=$(dirname "$0")

vault secrets list -format=json | grep -q '"transit/"' || vault secrets enable -path=transit transit
for key in sentinel-integrations sentinel-pii; do
  vault read "transit/keys/$key" >/dev/null 2>&1 ||
    vault write -f "transit/keys/$key" type=aes256-gcm96 derived=true exportable=false
done
vault policy write sentinel-app "$here/policy-sentinel-app.hcl"
printf 'path "secret/data/sentinelcti/*" { capabilities = ["read"] }\n' | vault policy write sentinelcti-eso -

vault auth list -format=json | grep -q '"kubernetes/"' || vault auth enable kubernetes
vault write auth/kubernetes/config kubernetes_host="$K8S_HOST"
vault write auth/kubernetes/role/sentinel-app \
  bound_service_account_names=sentinel-api,sentinel-worker,sentinel-beat,sentinel-jobs \
  bound_service_account_namespaces="$ns" audience=vault policies=sentinel-app token_ttl=1h token_max_ttl=4h
vault write auth/kubernetes/role/sentinelcti-eso \
  bound_service_account_names=sentinel-external-secrets bound_service_account_namespaces="$ns" \
  policies=sentinelcti-eso token_ttl=15m
