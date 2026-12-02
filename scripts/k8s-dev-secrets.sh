#!/usr/bin/env bash
# Create (or keep) the Secrets the dev overlay expects, with random values. Nothing secret lives in git.
#   sentinel-datastore-secrets  POSTGRES_PASSWORD, SENTINEL_DB_OWNER_PASSWORD, SENTINEL_DB_APP_PASSWORD,
#                               REDIS_PASSWORD, VAULT_DEV_ROOT_TOKEN, SENTINEL_VAULT_APP_TOKEN
#   sentinel-app-secrets        SENTINEL_DATABASE_URL, SENTINEL_REDIS_URL, SENTINEL_VAULT_TOKEN,
#                               SENTINEL_BLIND_INDEX_KEY, SENTINEL_OIDC_CLIENT_SECRET
#   sentinel-migrate-secrets    SENTINEL_MIGRATIONS_DATABASE_URL
# Usage: scripts/k8s-dev-secrets.sh [namespace]   (OIDC_CLIENT_SECRET=... to match your IdP client)
set -euo pipefail
ns=${1:-sentinelcti}

if kubectl -n "$ns" get secret sentinel-datastore-secrets >/dev/null 2>&1; then
  echo "secrets already exist in namespace $ns; delete them first to regenerate" >&2
  exit 0
fi
kubectl get namespace "$ns" >/dev/null 2>&1 || kubectl create namespace "$ns"

rnd() { openssl rand -hex 16; }
pg_pw=$(rnd) owner_pw=$(rnd) app_pw=$(rnd) redis_pw=$(rnd) root_tok=$(rnd) app_tok=$(rnd)
oidc=${OIDC_CLIENT_SECRET:-$(rnd)}

kubectl -n "$ns" create secret generic sentinel-datastore-secrets \
  --from-literal=POSTGRES_PASSWORD="$pg_pw" \
  --from-literal=SENTINEL_DB_OWNER_PASSWORD="$owner_pw" \
  --from-literal=SENTINEL_DB_APP_PASSWORD="$app_pw" \
  --from-literal=REDIS_PASSWORD="$redis_pw" \
  --from-literal=VAULT_DEV_ROOT_TOKEN="$root_tok" \
  --from-literal=SENTINEL_VAULT_APP_TOKEN="$app_tok"
kubectl -n "$ns" create secret generic sentinel-app-secrets \
  --from-literal=SENTINEL_DATABASE_URL="postgresql+asyncpg://sentinel_app:${app_pw}@postgres:5432/sentinel" \
  --from-literal=SENTINEL_REDIS_URL="redis://:${redis_pw}@redis:6379/0" \
  --from-literal=SENTINEL_VAULT_TOKEN="$app_tok" \
  --from-literal=SENTINEL_BLIND_INDEX_KEY="$(openssl rand -base64 32)" \
  --from-literal=SENTINEL_OIDC_CLIENT_SECRET="$oidc"
kubectl -n "$ns" create secret generic sentinel-migrate-secrets \
  --from-literal=SENTINEL_MIGRATIONS_DATABASE_URL="postgresql+asyncpg://sentinel_owner:${owner_pw}@postgres:5432/sentinel"
echo "created dev secrets in namespace $ns"
