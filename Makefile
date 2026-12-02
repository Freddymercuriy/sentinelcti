# SentinelCTI developer and CI entry points. `make help` lists the targets.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

PROJECT ?= sentinelcti
COMPOSE ?= docker compose -p $(PROJECT)
# The backend venv runs Python 3.12; a foreign PYTHONPATH (e.g. a 3.14 site-packages) breaks it.
UV ?= env -u PYTHONPATH uv
WAIT_TIMEOUT ?= 300

FRONTEND_DEPS := $(if $(wildcard frontend/package.json),frontend/node_modules)

# The web service needs ./frontend (Next.js). Until the frontend exists in this checkout it is left out of
# `make up`/`make build` automatically; WEB=0 or WEB=1 overrides the detection.
WEB ?= $(if $(wildcard frontend/package.json),1,0)
SERVICES := $(shell $(COMPOSE) config --services 2>/dev/null | grep -v -x -e bootstrap $(if $(filter 0,$(WEB)),-e web) | tr '\n' ' ')

K8S_DIR := deploy/k8s
K8S_OUT ?= out/k8s
K8S_VERSION ?= 1.31.0
KUBECONFORM ?= kubeconform
KUBECONFORM_FLAGS := -strict -summary -kubernetes-version $(K8S_VERSION) -ignore-missing-schemas \
	-schema-location default \
	-schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'

.PHONY: help gen-env up down clean logs ps build migrate seed bootstrap attack-sync load-secrets telegram-login telegram-logout regional-smoke darkweb-check e2e totp psql \
	test lint fmt typecheck k8s-render k8s-validate actionlint tools

help: ## List targets
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

gen-env: ## Create .env from .env.example with random secrets (FORCE=1 to overwrite)
	@scripts/gen-env.sh .env.example .env

.env:
	@echo ".env is missing: run 'make gen-env' first" >&2; exit 1

up: .env ## Build and start the dev stack, wait until healthy, then run the bootstrap step
	@test -n "$(SERVICES)" || { echo "docker compose config failed (check .env)" >&2; exit 1; }
	@echo "services: $(SERVICES)"
	$(COMPOSE) up -d --build --wait --wait-timeout $(WAIT_TIMEOUT) $(SERVICES)
	$(MAKE) --no-print-directory bootstrap BOOTSTRAP_RUN_FLAGS=--no-deps
	@echo "ready: http://localhost:8088 (api /api), Keycloak http://localhost:8080, Mailpit http://localhost:8025"

down: ## Stop the stack (keeps volumes)
	$(COMPOSE) down --remove-orphans

clean: ## Stop the stack and delete its volumes
	$(COMPOSE) down -v --remove-orphans

logs: ## Follow logs (S=service to filter)
	$(COMPOSE) logs -f --tail=200 $(S)

ps: ## Show service status
	$(COMPOSE) ps -a

build: .env ## Build the images
	$(COMPOSE) build $(filter migrate web,$(SERVICES))

migrate: .env ## Run alembic upgrade head + seed (one-shot)
	$(COMPOSE) run --rm migrate

seed: .env ## Apply idempotent seed data
	$(COMPOSE) run --rm migrate sh -c 'SENTINEL_DATABASE_URL="$$SENTINEL_MIGRATIONS_DATABASE_URL" python -m app.cli seed'

bootstrap: .env ## Deploy step: load third-party keys from .env (if set) and queue the ATT&CK sync
	$(COMPOSE) --profile tools run --rm $(BOOTSTRAP_RUN_FLAGS) bootstrap

attack-sync: .env ## Queue sentinel.feeds.attack_sync now
	$(COMPOSE) exec -T worker celery -A app.workers.celery_app call sentinel.feeds.attack_sync --queue feeds

load-secrets: .env ## Store NVD/abuse.ch/OTX/HIBP/MISP keys, Telegram api_id/hash and the feed bot token from .env (encrypted)
	$(COMPOSE) --profile tools run --rm bootstrap python -m app.cli load-secrets

# Interactive (owner only): phone, code and 2FA password are read with getpass inside the worker image and never
# echoed or stored; only the Telegram session is stored, Vault-encrypted. Needs a TTY (-it).
telegram-login: .env ## Log the Telegram reader account in (interactive; needs make load-secrets first)
	$(COMPOSE) run --rm -it --no-deps worker python -m app.cli telegram-login

telegram-logout: .env ## Log the Telegram reader session out and delete the stored session
	$(COMPOSE) run --rm --no-deps worker python -m app.cli telegram-logout

# Owner consent only: sends ONE real test post to the Telegram feed channel (the channel loaded by load-secrets from
# TELEGRAM_BOT_TOKEN/TELEGRAM_CHANNEL_ID). Checks getMe/getChat/getChatMember first. Never run by CI or tests.
regional-smoke: .env ## Send ONE test post to the Telegram feed channel (needs CONFIRM=yes)
	@if [ "$(CONFIRM)" != "yes" ]; then echo "refused: this posts to the real Telegram channel; run make regional-smoke CONFIRM=yes"; exit 2; fi
	$(COMPOSE) run --rm --no-deps worker python -m app.cli regional-smoke --confirm yes

# Module 8 stage 6 (onion listings), owner only: needs `docker compose --profile darkweb up -d` first. Inside the
# running darkweb-worker it asserts that a direct TCP connection to 1.1.1.1:443 fails, that DNS for example.com fails
# and that Tor refuses a clearnet host (OnionTrafficOnly). Contacts no onion service. Never run by CI or tests.
darkweb-check: .env ## Prove the darkweb worker has no clearnet path (needs the darkweb profile running)
	$(COMPOSE) --profile darkweb exec -T darkweb-worker python -m app.regional.darkweb.check

e2e: .env ## Scripted OIDC + TOTP login, RBAC and Vault checks against the running stack
	cd backend && $(UV) run --frozen python ../scripts/e2e_login.py

totp: .env ## Print the current TOTP of a demo user (USER=admin|analyst|viewer)
	@cd backend && $(UV) run --frozen python ../scripts/totp.py $(or $(filter admin analyst viewer,$(USER)),analyst)

psql: .env ## psql shell as the postgres superuser
	$(COMPOSE) exec postgres psql -U postgres -d sentinel

frontend/node_modules: frontend/package-lock.json
	cd frontend && npm ci --no-audit --no-fund
	@touch $@

test: $(FRONTEND_DEPS) ## Backend tests (needs the test Postgres on 127.0.0.1:55432) and frontend tests if present
	cd backend && $(UV) run pytest tests -q -p no:cacheprovider
	@if [ -f frontend/package.json ]; then cd frontend && npm test --if-present; fi

lint: $(FRONTEND_DEPS) ## ruff check + format check (backend), npm lint (frontend if present)
	cd backend && $(UV) run ruff check app tests && $(UV) run ruff format --check app tests
	@if [ -f frontend/package.json ]; then cd frontend && npm run lint --if-present; fi

typecheck: $(FRONTEND_DEPS) ## mypy (backend), tsc (frontend if present)
	cd backend && $(UV) run mypy app
	@if [ -f frontend/package.json ]; then cd frontend && npm run typecheck --if-present; fi

fmt: ## Format and auto-fix (backend)
	cd backend && $(UV) run ruff format app tests && $(UV) run ruff check --fix app tests

k8s-render: ## Render the dev and prod overlays into out/k8s/
	@mkdir -p $(K8S_OUT)
	kubectl kustomize $(K8S_DIR)/overlays/dev > $(K8S_OUT)/dev.yaml
	kubectl kustomize $(K8S_DIR)/overlays/prod > $(K8S_OUT)/prod.yaml
	@wc -l $(K8S_OUT)/dev.yaml $(K8S_OUT)/prod.yaml

k8s-validate: k8s-render ## kubeconform (strict) against Kubernetes $(K8S_VERSION) schemas
	$(KUBECONFORM) $(KUBECONFORM_FLAGS) $(K8S_OUT)/dev.yaml
	$(KUBECONFORM) $(KUBECONFORM_FLAGS) $(K8S_OUT)/prod.yaml

actionlint: ## Lint the GitHub Actions workflows
	actionlint -color

tools: ## Install kubeconform and actionlint into ~/.local/bin (sha256-verified)
	scripts/install-tools.sh
