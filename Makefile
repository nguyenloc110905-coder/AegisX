SHELL := /bin/sh

ENV_FILE := $(if $(wildcard .env),.env,.env.example)
CONTAINER_COMPOSE ?= docker compose
COMPOSE := $(CONTAINER_COMPOSE) --env-file $(ENV_FILE)

UV ?= $(HOME)/.local/bin/uv
AEGISX_CLANG ?= clang
AEGISX_BPFTOOL ?= bpftool
HELPER_BUILD_ENV := AEGISX_CLANG=$(AEGISX_CLANG) AEGISX_BPFTOOL=$(AEGISX_BPFTOOL)

.PHONY: check compose-config db-up db-down db-logs api-sync api-test api-lint api-type api-migrate api-run agent-sync agent-test agent-lint agent-type agent-once agent-run launcher-install launcher-test launcher-lint launcher-type helper-test helper-lint helper-build helper-integration

check:
	sh scripts/check-foundation.sh
	git diff --check
	$(COMPOSE) config --quiet

compose-config:
	$(COMPOSE) config

db-up:
	$(COMPOSE) up -d --wait postgres

db-down:
	$(COMPOSE) down

db-logs:
	$(COMPOSE) logs -f postgres

api-sync:
	$(UV) sync --project apps/api --all-groups

api-test:
	$(UV) run --project apps/api pytest apps/api/tests

api-lint:
	$(UV) run --project apps/api ruff check apps/api/src apps/api/tests

api-type:
	cd apps/api && $(UV) run mypy

api-migrate:
	$(UV) run --project apps/api alembic -c apps/api/alembic.ini upgrade head

api-run:
	cd apps/api && $(UV) run uvicorn aegisx_api.main:app --host 127.0.0.1 --port 8000 --reload

agent-sync:
	$(UV) sync --project apps/agent --all-groups

agent-test:
	$(UV) run --project apps/agent pytest apps/agent/tests

agent-lint:
	$(UV) run --project apps/agent ruff check apps/agent/src apps/agent/tests

agent-type:
	cd apps/agent && $(UV) run mypy

agent-once:
	$(UV) run --project apps/agent aegisx-agent collect-once

agent-run:
	$(UV) run --project apps/agent aegisx-agent run

helper-test:
	$(HELPER_BUILD_ENV) cargo test --manifest-path components/ebpf-helper/Cargo.toml

helper-lint:
	$(HELPER_BUILD_ENV) cargo fmt --manifest-path components/ebpf-helper/Cargo.toml --check
	$(HELPER_BUILD_ENV) cargo clippy --manifest-path components/ebpf-helper/Cargo.toml --all-targets -- -D warnings

helper-build:
	$(HELPER_BUILD_ENV) cargo build --manifest-path components/ebpf-helper/Cargo.toml --release

helper-integration:
	@test -n "$(HELPER)" || (echo "set HELPER=/absolute/path/to/capability-enabled-helper" >&2; exit 2)
	./scripts/test-realtime-helper.sh "$(HELPER)"

launcher-install:
	./scripts/install-aegisx

launcher-test:
	$(UV) run --project tools/launcher pytest tools/launcher/tests

launcher-lint:
	$(UV) run --project tools/launcher ruff check tools/launcher/src tools/launcher/tests

launcher-type:
	cd tools/launcher && $(UV) run mypy
