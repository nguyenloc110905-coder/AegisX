# Background Service Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Inline implementation, one fresh whole-branch review.

**Goal:** Default background/boot operation with unchanged collector/engine authority.

**Architecture:** Prepared ordinary-user stack worker, fixed systemd user unit and
explicit linger setup; CLI lifecycle separate from evidence reads and realtime consent.

**Tech Stack:** Existing stdlib Python launcher, systemd user manager/loginctl, existing Compose and prepared Python environments.

**Spec:** `docs/superpowers/specs/2026-10-23-background-service-design.md`; approved intent in chat.

## Global Constraints

- No root Python, new helper caps, sudo-S/password storage, data deletion or engine changes.
- Fixed aegisx.service user unit; refuse foreign/modified units/drop-ins.
- No uv sync at boot; bounded restart3/300seconds, delay10seconds, stop90seconds.
- Installer default explains persistent monitoring, --no-service opt-out; linger is verified.
- No actual reboot/logout acceptance without separate request. Preserve main user dirt.

## Review Focus

1. SIGTERM during startup/shutdown must not leave application children running.
2. systemd environment/path handling must not disable consented eBPF or expose credentials.
3. Missing user bus/linger/dependencies must not claim successful boot operation.
4. Stop/uninstall must not target foreign units or delete evidence/other linger-dependent services.
5. Read commands must stay side-effect-free; service state is not collector health.

## Task 1: Prepared stack worker

**Files:** `runtime.py`, new `service_worker.py`; launcher runtime/worker tests.
**Interfaces:** `AegisXRuntime.run(show_ui=False, prepared=False)`; `service_worker.main(argv)`.

- [x] RED tests: prepared boot uses fixed venv interpreters, no sync, refuses missing env before DB; worker SIGTERM cleanup, unexpected0exit becomes failure.
- [x] Implement prepared path and signal boundary, retain normal foreground setup.
- [x] Run full launcher suite and commit.

## Task 2: Service ownership/lifecycle and CLI

**Files:** new `service.py`, tests `test_service.py`; `cli.py`, CLI tests.
**Interfaces:** `ServiceManager(root)` render/install/start/stop/restart/status/disable/uninstall/logs; no free-form unit/root selectors to elevated command.

- [x] RED temporary-file tests for owned unit, foreign/symlink/drop-in refusal, quoted paths, actual unit verification, denied/rechecked linger, failed start, uninstall evidence preservation.
- [x] Implement fixed unit, manager preflight/ownership and explicit fixed loginctl operation; no root execution of checkout code.
- [x] RED CLI tests for run background/foreground, service commands, invalid flag combinations and no read regression; implement dispatch.
- [x] Run full launcher tests, Ruff/mypy; commit.

## Task 3: Installer and acceptance/docs

**Files:** `scripts/install-aegisx`, installer behavior tests; manual, progress, implementation map, validation report.

- [x] RED installer execution tests with controlled tool doubles: default disclosure/consent, --yes, --no-service, failed provisioning and no privileged Python.
- [x] Implement preparation/service handoff and documentation; preserve optional realtime consent unchanged.
- [x] Full API/PostgreSQL, agent, launcher, Python lint/types, systemd-analyze, Compose and migration checks. Exercise an owned service with isolated state/DB and stop/restart/log retrieval.
- [x] Fresh whole-branch review, one TDD fix pass; publish feature branch. Host install/linger only after review and with honest auth/boot-test limitations. Do not silently merge dirty main.

Rollout findings and extra TDD repairs: persisted provider selection to prevent
Docker/Podman DB identity mismatch; temporary CLI test state when the real unit is
active. No telemetry/engine/security-boundary redesign. Alembic check-name drift
remains an explicit pre-existing failure, not a passed verification claim.
