# syntax=docker/dockerfile:1
#
# SentinelCTI web (Next.js, `output: "standalone"` in next.config). Three stages: deps (npm ci), build
# (npm run build with SENTINEL_API_ORIGIN), runtime (only .next/standalone + .next/static + public,
# `node server.js` on 3000).
# Runtime contract: non-root uid/gid 10001, read-only root filesystem with writable /tmp and /app/.next/cache.
# NODE_IMAGE is pinned by digest. Note: Node.js 20 is end-of-life (April 2026); move to node:22-alpine or
# node:24-alpine together with the frontend's engines field.

ARG NODE_IMAGE=node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293

# ------------------------------------------------------------------------------------------ dependencies
FROM ${NODE_IMAGE} AS deps
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1 \
    npm_config_fund=false \
    npm_config_audit=false \
    npm_config_update_notifier=false
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

# ----------------------------------------------------------------------------------------------- build
FROM ${NODE_IMAGE} AS build
# `next build` bakes the /api/* rewrite target into the standalone server (next.config.ts). The default is the
# api Service/compose service name on port 8000, which is right for both compose and Kubernetes (same namespace).
ARG SENTINEL_API_ORIGIN=http://api:8000
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1 \
    NODE_ENV=production \
    SENTINEL_API_ORIGIN=${SENTINEL_API_ORIGIN}
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# public/ is optional in a Next.js app but copied below; standalone output is required.
RUN mkdir -p public && npm run build
RUN test -f .next/standalone/server.js || { echo 'next.config must set output: "standalone"' >&2; exit 1; }

# --------------------------------------------------------------------------------------------- runtime
FROM ${NODE_IMAGE} AS runtime
LABEL org.opencontainers.image.title="sentinelcti-web" \
      org.opencontainers.image.description="SentinelCTI web UI (Next.js standalone server)"
WORKDIR /app
# No package managers at runtime (npm/npx/yarn/corepack only widen the attack surface and the CVE count).
# apk upgrade: the node:20 images are no longer rebuilt (EOL), so pull the fixed Alpine packages (openssl,
# musl, zlib) here.
RUN set -eux; \
    apk upgrade --no-cache; \
    addgroup -S -g 10001 sentinel; \
    adduser -S -D -H -u 10001 -G sentinel -h /nonexistent -s /sbin/nologin sentinel; \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
           /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg /root/.npm
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0
COPY --from=build /app/public ./public
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
# Writable cache dir for image optimisation / ISR; mount a tmpfs or emptyDir here with a read-only root fs.
RUN mkdir -p .next/cache && chown 10001:10001 .next/cache
USER 10001:10001
EXPOSE 3000
CMD ["node", "server.js"]
