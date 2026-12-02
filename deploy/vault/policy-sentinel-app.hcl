# Least-privilege policy for SentinelCTI api/worker/beat (dev token in compose, Kubernetes auth role in k8s).
# Envelope encryption only: the application can never read or export the Transit keys themselves.

path "transit/encrypt/sentinel-integrations" { capabilities = ["update"] }
path "transit/decrypt/sentinel-integrations" { capabilities = ["update"] }
path "transit/rewrap/sentinel-integrations"  { capabilities = ["update"] }

path "transit/encrypt/sentinel-pii" { capabilities = ["update"] }
path "transit/decrypt/sentinel-pii" { capabilities = ["update"] }
path "transit/rewrap/sentinel-pii"  { capabilities = ["update"] }

# Infra secrets (KV v2), read-only, if the deployment chooses to read them directly.
path "secret/data/sentinelcti/*" { capabilities = ["read"] }
