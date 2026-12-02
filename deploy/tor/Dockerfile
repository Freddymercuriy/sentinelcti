# syntax=docker/dockerfile:1
#
# SentinelCTI tor client (Module 8 stage 6, onion listings): the darkweb worker's only way out.
#
#   docker build -t sentinelcti/tor deploy/tor     (CI and `docker compose --profile darkweb` build it)
#
# Debian trixie's `tor` package and nothing else (trixie ships 0.4.9.15-0+deb13u1, checked with the Debian archive
# on 2026-12-02; upstream stable is 0.4.9.17). Runtime contract: non-root uid/gid 10050, read-only root filesystem,
# the only writable path is /var/lib/tor (tmpfs in compose, emptyDir in Kubernetes), where tor creates its
# DataDirectory /var/lib/tor/data (mode 0700) on start. SOCKS on 9050 only (torrc: OnionTrafficOnly, SafeSocks; no
# DNSPort, no ControlPort). The base image is pinned by digest (debian:trixie-slim, index digest from Docker Hub on
# 2026-12-02); bump it deliberately.

ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${DEBIAN_IMAGE}

# Debian security updates are applied on top of the pinned base (as in backend/Dockerfile), so fixable CVEs in the
# base layers do not wait for a base bump; CI's Trivy scan fails on any fixable HIGH/CRITICAL that is left.
RUN set -eux; \
    apt-get update; \
    apt-get -y upgrade --no-install-recommends; \
    apt-get install -y --no-install-recommends tor; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*; \
    groupadd --system --gid 10050 sentinel-tor; \
    useradd --system --uid 10050 --gid 10050 --home-dir /var/lib/tor --no-create-home \
        --shell /usr/sbin/nologin sentinel-tor; \
    install -d -o 10050 -g 10050 -m 0700 /var/lib/tor; \
    tor --version

COPY --chmod=0444 torrc /etc/tor/torrc

USER 10050:10050
EXPOSE 9050
ENTRYPOINT ["tor", "-f", "/etc/tor/torrc"]
