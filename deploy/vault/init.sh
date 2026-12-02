#!/bin/sh
# One-shot, idempotent Vault initialisation for the dev stack (compose service "vault-init").
#   - enables the Transit engine
#   - creates the derived (context-bound) AES-256-GCM keys sentinel-integrations and sentinel-pii
#   - writes the least-privilege policy "sentinel-app"
#   - creates the application token SENTINEL_VAULT_APP_TOKEN with that policy (the app never gets root)
# Env: VAULT_ADDR, VAULT_TOKEN (dev root token), SENTINEL_VAULT_APP_TOKEN.
set -eu
: "${VAULT_ADDR:?}" "${VAULT_TOKEN:?}" "${SENTINEL_VAULT_APP_TOKEN:?}"
here=$(dirname "$0")

i=0
until vault status >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -gt 60 ] && { echo "vault not ready" >&2; exit 1; }; sleep 1
done

if ! vault secrets list -format=json | grep -q '"transit/"'; then
  vault secrets enable -path=transit transit
fi
for key in sentinel-integrations sentinel-pii; do
  if ! vault read -format=json "transit/keys/$key" >/dev/null 2>&1; then
    vault write -f "transit/keys/$key" type=aes256-gcm96 derived=true exportable=false
  fi
done

vault policy write sentinel-app "$here/policy-sentinel-app.hcl"

if ! vault token lookup "$SENTINEL_VAULT_APP_TOKEN" >/dev/null 2>&1; then
  vault token create -id="$SENTINEL_VAULT_APP_TOKEN" -policy=sentinel-app -orphan \
    -display-name=sentinelcti-app -ttl=768h >/dev/null
fi
echo "vault-init: transit keys and app token ready"
