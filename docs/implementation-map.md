# AegisX Current Implementation Map

## Behavior Detection v2 (2026-11-14)

- Agent `command_line_observations.py`: bounded durable snapshot fingerprinting;
  collector/coordinator/runner reuse existing scans and journal-before-ACK.
- API `schemas/event.py`: strict complete command observation contract.
- `detection/rules/command_line.py`:14 rules; `detection/defaults.py`:20 defaults.
- `detection/behavior_risk.py`: dimension-max urgency, bounded corroboration.
- `services/behavior.py`: one strong Candidate/source Event.
- `incident/behavior_policy.py`: deterministic strong-command promotion;
  `services/incident.py`: policy-specific scoring, existing lifecycle unchanged.
- `operator/presentation.py`: plain-language new rules and Incident output.
- `labs/safe-behaviors/high_priority.py`: bounded zero-input loopback fixtures.
- No migration, new privilege, AI or response executor.

[Behavior contract and safe demo](behavior-detection-v2.md).

This document maps the source code through the verified Milestone 6A Incident Foundation,
one-command developer bundle, telemetry signal-quality hardening, endpoint local journal,
consent-driven realtime process telemetry, and CLI-first operator triage. It does not treat plans,
backlogs, or README claims as implementation evidence.

## 1. Current status

The repository has working foundations, an async FastAPI ingestion backend, PostgreSQL migrations, a Linux telemetry agent, deterministic detection/correlation foundations, the Milestone 6A Incident Foundation, read-only operator CLI commands, and a one-command local developer launcher. The TUI was removed in favor of CLI-first operation. Web/desktop UI, notifications, and response actions are not implemented. AI Investigator has been removed from the roadmap.

### Implemented

- Reconciliation progress deadline: successful durable lifecycle writes through the frozen finite
  prefix renew only an unexpired timeout; session-local counter, unchanged drained HEALTH gate,
  and no extension from newer traffic. Native old/fixed backpressure A/B and deterministic
  regression tests;900 native-journal Events also passed real HTTP/PostgreSQL replay/readback
  with900 duplicates on retry: [report](validation/2026-11-04-reconciliation-progress-deadline.md).
- Daily integration: reconciliation and journal hotpath fixes are on local main. Known-valid
  byte accounting survives metadata-only delivery commits; quota eviction streams eligible rows
  instead of fetching the entire history. Retention/quota/evidence contracts unchanged.
  [Native daily-host acceptance and limits](validation/2026-11-06-daily-realtime-integration.md).
- Pure default rule
  `EXEC_ZERO_LINK_FILE` in `detection/rules/exec_file.py`; strict v2 available
  regular final-file metadata/link_count0, low/10, exact Event evidence. No
  malware verdict, v1 rescore, correlation/Incident policy or response. Automated
  HTTP/PostgreSQL replay/control coverage and native linked/zero-link controls exist.
  See [integration evidence](validation/2026-11-06-zero-link-integration.md),
  [VM trial](validation/2026-11-03-zero-link-exec.md) and
  [bounded delivery order](detection-v1-roadmap.md).

- Read-only `fd-summary` command: bounded latest-window grouping of existing FD
  Detections, lexical path/real-UID context, full-incarnation counts and sample
  Event links; explicit partial-report flags, no classification/score/evidence change.

- PostgreSQL 17 development service through Compose.
- FastAPI liveness/readiness, Linux device registration, bearer-token authentication, and typed idempotent telemetry ingestion.
- Async SQLAlchemy Device/Event/Detection/CorrelationCandidate/Incident persistence and eight Alembic migrations.
- Migration0008 aligns the historical doubled realtime check names with the Event
  model by reversible metadata-only renames; existing evidence/check semantics stay
  intact, with bounded locks and transactional refusal of ambiguous/missing,
  wrong-type, unvalidated or nonstandard-predicate named checks.
- Linux system snapshots plus process and network transition collectors; high-volume process
  resource and network observation Events are opt-in and disabled by default.
- Agent normalization, registration, local identity/credential persistence, async-adapted schema-v3
  SQLite journal, offline recovery, and independent capture/delivery execution.
- Connection-local exact payload accounting avoids per-Event retained-history scans,
  invalidates on own/external mutations and restart, and protects incoming duplicate IDs
  during quota pruning. Quota, FULL durability, checksum and durable-before-ACK remain intact.
- Consent-driven Rust/libbpf CO-RE helper for process-leader fork/exec/exit, exact
  `CAP_BPF,CAP_PERFMON`, a strict sequenced socket protocol, deterministic UUIDv5,
  durable-before-ACK, health/loss counters, polling reconciliation/fallback, and bounded restart.
- Concurrent reconciliation snapshots with a finite post-snapshot produced/consumed fence;
  incarnation-aware `/proc` start-tick matching, EXIT-race retention, bounded timeout/cleanup,
  and structured reconciliation completion/failure logs. See the
  [repair report](validation/2026-10-07-reconciliation-repair.md).
- Schema-version-1 events: system status; polling/realtime process lifecycle, process exec/resource
  usage, coverage gaps; and network listener/connection observed/opened/closed.
- FastAPI shutdown disposal and automated real-PostgreSQL Device/Event/Detection/CorrelationCandidate integration coverage.
- Modular rule registry, rule-agnostic Detection Engine, deterministic scoring, transactional
  Detection persistence, low-noise default `LISTENER_OPENED` and the bounded first execution pack:
  `EXEC_TEMP_PATH` (low/10), `EXEC_TEMP_PATH_UID0` (medium/20), `EXEC_FD_PATH` (low/10).
  They evaluate complete realtime exec evidence only, not malware identity or privilege escalation.
  See [execution-behavior.md](execution-behavior.md). `PROCESS_STARTED` remains a tested
  rule class but is intentionally absent from the default registry.
- Deterministic `PROCESS_LISTENER_ACTIVITY` correlation with bounded evidence loading, a configurable inclusive window, relational Candidate evidence, savepoint-isolated failure handling, and one Candidate per canonical process identity.
- Incident Foundation (Milestone 6A): `Incident`/`IncidentStatusTransition` models, `incident_correlation_candidates`/`incident_detections`/`incident_events` association tables, Alembic migration `0005_incident_foundation`, abstract `IncidentPromotionPolicy`/`IncidentPolicyRegistry`, `IncidentService` with advisory-lock-based promotion, sliding-window attachment, idempotency guard, and audit transitions. No production policy for `PROCESS_LISTENER_ACTIVITY` was added.
- Data Retention Foundation: versioned Event-family policy, aggregate status/dry-run reporting,
  Candidate/Incident evidence protection, and explicit batched pruning under migration
  `0006_event_retention_index`.
- Local Telemetry Journal Foundation: schema-v3 in-place legacy migration, append-before-send,
  persistent `PENDING`/`ACKED`/`QUARANTINED` rows, deterministic priority retention, logical quota,
  bounded gap reporting, checksum verification, and Docker-free local maintenance commands.
- Operator signal hygiene: Overview separates enrolled/recent/stale devices, shows only
  positive-score Detections as 24-hour security signals, retains score-zero matches as
  informational evidence, and excludes active Incident records missing Candidate/Detection/Event
  links while reporting their count.
- CLI `watch` samples bounded summaries every5seconds after each completed read; lists/details
  remain ordinary independent reads. A private agent runtime heartbeat
  reports actual local realtime/polling/fallback state, with bounded validation and freshness checks.

- Credential-change experimental foundation (verified on feature branch only): separate checked task-scoped CO-RE
  collector and explicit AGXR2 framing have passed Task1's native Fedora VM gate,
  including PID reuse, namespace/thread cases and injected failures. Agent strict v2
  parsing/normalization, independent coverage, durable journal-before-ACK, pending-write
  retry and fail-closed consent consumer now exist on the feature branch. A real VM
  ordinary-user agent/source/SQLite reopen-and-replay test passes. Typed API ingestion,
  low/10 `EFFECTIVE_UID_ZERO_TRANSITION`, exact Event evidence projection and source-aware
  policy-v3 SECURITY30day retention are implemented/tested on the branch, including
  dedicated PostgreSQL replay/failure isolation. Separate credential consent commands,
  both-receipt/config rollback and runtime2 component visibility are implemented.
  Native offline/reopen/replay/backend acceptance and a read-only PostgreSQL audit
  passed; fresh review's outage-accounting defect is fixed with six real-SQLite
  regressions and full host/VM agent verification. Feature branch published; no main/host
  rollout. See [pipeline acceptance](validation/2026-10-28-credential-change.md).

- Exec File Provenance Foundation (verified feature branch,2026-11-03): optional
  metadata2 kernel inode/superblock context on existing successful exec Events,
  checked384byte enriched collector with pre-attach legacy fallback, AGXR3 and
  independent hash-bound root-owned consent. Legacy ABI/frames/metadata1 remain
  unchanged; UUID, journal-before-ACK, first-write-wins and strict u64 persistence
  are preserved. Kernel device is explicitly not portable fstat identity/trust.
  Same bytes passed Fedora/Btrfs and Ubuntu/ext4 native pipeline, actual PID reuse,
  partial-read/load faults, bounded loss/overhead and60 exact PostgreSQL/CLI
  metadata readbacks. Actual product CLI/sudo/PAM install, all4 consent combinations,
  rollback, locking and agent guard passed on an explicitly authorized separate
  Fedora administrator fixture; its privileges/credentials were revoked afterward.
  Bounded CLI detail shows validated metadata and scope notes, not arbitrary raw
  payload. Fresh review's stale active-status defect is fixed with6 regressions.
  API486/agent407/launcher255/Rust43pass, declared native/report skips documented;
  relevant native cases separately executed. No new rules, scores, Incidents,
  Response, packaging guarantee, main/remote integration or daily-host activation.
  [Native proof](validation/2026-10-28-exec-file-provenance.md),
  [CLI evidence](validation/2026-10-31-exec-provenance-cli.md),
  [Installer acceptance](validation/2026-11-03-provenance-installer-acceptance.md).
  Plan: [exec provenance](superpowers/plans/2026-10-28-exec-file-provenance-foundation.md).

### Partially implemented

- Realtime coverage remains bounded by ring/ingest capacity, complete polling access, and the
  tick-precision kernel-to-polling cross-check. The October 6 queued-FORK ordering failure is
  repaired; its historical failed report is retained. Same-PID reuse within a `/proc` tick or
  changed cached boot-clock basis can remain ambiguous. Execution path context signals now exist,
  but malware attribution, credential-transition and file-behavior detection are absent;
  process capture is not their detection coverage.
- Process lifecycle completeness under OS races: starts and exits require complete consecutive snapshots, so any inaccessible/vanished record deliberately defers lifecycle transitions until a later complete comparison.
- Network lifecycle fidelity depends on complete snapshots; malformed or denied OS data intentionally defers transition comparison.
- Operational logging beyond correlation: JSON agent cycle logs and bounded correlation outcome logs exist, but there is no request correlation middleware or centralized exception logging.
- Agent service lifecycle: prepared ordinary-user systemd unit, consented install/uninstall,
  verified linger and bounded restart exist; actual reboot acceptance remains a separate gate.
- Realtime distribution: development install/enable/disable and supported-host proof exist, but no
  signed public package or verified `aarch64` artifact exists. The managed user service still depends on this checkout.
- API architecture: telemetry ingestion has a service boundary; device registration still persists
  directly in its route. The console has a read-only repository, but write paths do not.
- Integration coverage: the core Device/Event/Detection/CorrelationCandidate flow has automated PostgreSQL coverage; most fast API tests still use SQLite for isolation.

### Planned only / not implemented

- File, service, persistence, authentication-log, DNS, Wi-Fi, and LAN collectors.
- Later detection packs, device-level risk aggregation, Incident query/timeline APIs, and response decisions.
- WebSocket, notifications, web application, attack-validation framework, coverage metrics, and systemd packaging.
- Device listing/status APIs, event query APIs, incident APIs, token rotation/revocation API, TLS deployment, and API container image.
- Selective synchronization, network eBPF/packet capture, local Detection/Correlation/Incident,
  signed or server-anchored journal integrity, and automatic Response.

### Verified checks

Latest execution-pack verification: 2026-10-09 local time; evidence and operational
limitations are recorded in [the validation report](validation/2026-10-09-execution-behavior.md).

- API: 246 pytest cases passed with PostgreSQL integration enabled; Ruff
  format/lint passed; strict mypy passed on 58 source files.
- Agent: 218 pytest cases passed; Ruff format/lint passed; strict mypy passed on 29 source files.
- Launcher: 95 pytest cases passed with isolated state; Ruff format/lint passed; strict mypy
  passed on 9 source files.
- The preceding unchanged native foundation passed Cargo format, Clippy with warnings denied,
  audit, 16 tests, release build, BPF ELF
  inspection, Rust/Python protocol vectors, and supported-host resource/load proof passed.
- PostgreSQL Alembic `upgrade head`, `current`, and `heads` reached the single
  `0007_realtime_process_identity (head)` on a dedicated database; the
  `0007 -> 0006 -> 0007` round trip passed.

## 2. Important project tree

```text
AegisX/
├── compose.yaml                         # Local PostgreSQL 17 service, health check, volume, limits.
├── Makefile                             # Root commands for infrastructure, API, and agent.
├── .env.example                         # Development PostgreSQL/API settings contract.
├── apps/
│   ├── api/
│   │   ├── pyproject.toml               # API package, dependencies, pytest/Ruff/mypy policy.
│   │   ├── alembic.ini                  # Alembic configuration.
│   │   ├── alembic/
│   │   │   ├── env.py                   # Async migration environment and model metadata.
│   │   │   └── versions/
│   │   │       ├── 0001_device_event.py # Creates Device/Event storage.
│   │   │       ├── 0002_network_fields.py # Adds indexed network correlation fields.
│   │   │       ├── 0003_detection_foundation.py # Creates Detection storage.
│   │   │       ├── 0004_correlation_foundation.py # Creates Candidate and evidence storage.
│   │   │       ├── 0005_incident_foundation.py # Creates Incident and audit/evidence storage.
│   │   │       ├── 0006_event_retention_index.py # Adds retention cutoff scan index.
│   │   │       └── 0007_realtime_process_identity.py # Promotes kernel identity fields.
│   │   ├── src/aegisx_api/
│   │   │   ├── main.py                  # FastAPI factory and module-level ASGI app.
│   │   │   ├── config.py                # Pydantic API settings.
│   │   │   ├── logging.py               # API structlog configuration.
│   │   │   ├── security.py              # Device-token generation and SHA-256 digest.
│   │   │   ├── detection/                # Rule contract, registry, engine, scoring, first rules.
│   │   │   ├── correlation/              # Strategy contract, registry, engine, process/listener strategy.
│   │   │   ├── incident/                 # Promotion policy abstraction and registry.
│   │   │   ├── maintenance/              # Versioned retention policy, reports, prune service/CLI.
│   │   │   ├── services/                 # Transactional ingestion, correlation, and Incident promotion.
│   │   │   ├── api/
│   │   │   │   ├── router.py            # Combines health/device/telemetry routers.
│   │   │   │   ├── health.py            # Liveness and database readiness routes.
│   │   │   │   ├── devices.py           # Device registration route and persistence.
│   │   │   │   ├── telemetry.py         # Batch deduplication and Event persistence.
│   │   │   │   └── dependencies.py      # Async sessions and bearer authentication.
│   │   │   ├── db/
│   │   │   │   ├── base.py              # Declarative base and constraint naming.
│   │   │   │   └── session.py           # Async engine/session construction.
│   │   │   ├── models/
│   │   │   │   ├── device.py            # Device SQLAlchemy model.
│   │   │   │   ├── event.py             # Event SQLAlchemy model and indexes.
│   │   │   │   ├── detection.py         # Detection evidence and score contributions.
│   │   │   │   ├── correlation.py       # Candidate model and relational evidence associations.
│   │   │   │   └── incident.py          # Incident, IncidentStatusTransition models and evidence associations.
│   │   │   └── schemas/
│   │   │       ├── device.py             # Registration request/response models.
│   │   │       └── event.py              # Discriminated event payload/envelope models.
│   │   └── tests/                         # 193 API/unit/PostgreSQL integration cases.
│   ├── agent/
│   │   ├── pyproject.toml                # Agent CLI package and quality configuration.
│   │   ├── src/aegisx_agent/
│   │   │   ├── cli.py                    # Collection plus local status/verify/prune commands.
│   │   │   ├── config.py                 # Agent settings and resource bounds.
│   │   │   ├── identity.py               # Stable private endpoint UUID file.
│   │   │   ├── credentials.py            # Private API credential persistence.
│   │   │   ├── events.py                 # Observation/NormalizedEvent and normalizer.
│   │   │   ├── api_client.py             # Async registration/ingestion HTTP client.
│   │   │   ├── local_policy.py           # Event priorities, retention, canonical JSON/checksum.
│   │   │   ├── local_types.py            # Immutable local status/verify/prune result contracts.
│   │   │   ├── local_store.py            # Schema-v3 SQLite journal, retention, verification, gaps.
│   │   │   ├── outbox.py                 # Async adapter and safe v0 delivery-only fallback.
│   │   │   ├── runner.py                 # Collect, queue, register, deliver, isolate errors.
│   │   │   ├── service.py                # Independent capture/delivery/realtime workers.
│   │   │   ├── logging.py                # Agent JSON logging configuration.
│   │   │   ├── realtime/                 # Protocol, normalization, coordinator, fallback.
│   │   │   └── collectors/
│   │   │       ├── base.py               # Collector protocol.
│   │   │       ├── system.py             # Host/kernel/uptime/CPU/RAM snapshot.
│   │   │       ├── process.py            # Bounded process/resource snapshots.
│   │   │       └── network.py            # Bounded listener/connection snapshots.
│   │   └── tests/                         # 193 collector/client/journal/realtime/CLI tests.
│   └── web/README.md                      # Boundary note only; no web source exists.
├── components/ebpf-helper/                # Rust/libbpf helper and CO-RE process programs.
├── packages/shared/README.md              # Boundary note only; no shared package exists.
└── docs/                                  # Design, progress, backlog, and this source map.
```

## 3. Conceptual pipeline map

### OS / System State

**Status: implemented.** `psutil`, `platform`, `socket`, `os`, and `time` read current Linux host state. Exact consumers are `SystemCollector.collect`, `ProcessCollector.collect`, and `NetworkCollector.collect` under `apps/agent/src/aegisx_agent/collectors/`.

### Collector

**Status: implemented for polled system/process/network plus event-driven process lifecycle.**
`Collector` remains the snapshot `collect()` protocol. The separate `realtime/` coordinator owns a
long-lived helper source, so event-driven capture is not forced into the polling interface.

### Normalizer

**Status: implemented.** Polling `normalize_observation()` adds UUID/UTC/schema data. Realtime
`normalize_kernel_record()` projects kernel boottime through a clock anchor and produces a
deterministic UUIDv5 from device, boot/process identity, kind, and event time. API validation remains
the typed trust boundary.

### Event

**Status: implemented at three layers.** Agent `NormalizedEvent` is a flexible transport model. API
`EventEnvelope` plus the discriminated payload models in `schemas/event.py` perform typed
validation. SQLAlchemy `Event` in `models/event.py` persists the validated payload and promoted
correlation fields.

### Ingest API

**Status: implemented.** `POST /api/v1/telemetry/events` maps to `ingest_events()` in `api/telemetry.py`. It accepts a non-empty batch bounded by `telemetry_batch_limit`, requires an active device bearer token, deduplicates UUIDs, persists new events, updates `last_seen_at`, and returns accepted/duplicate counts.

### Validation

**Status: implemented for the twelve supported event types.** FastAPI/Pydantic validates
`EventBatchRequest` and the `TelemetryEvent` discriminated union before the handler runs. IPv4/IPv6
addresses, port ranges, PID/resource ranges, schema version, event type, severity, and batch length
are bounded. Observation Events remain accepted even when their agent emission is disabled by
default. The agent-side `Observation` remains deliberately flexible.

### Database

**Status: implemented.** Async SQLAlchemy stores `Device`, `Event`, `Detection`, `CorrelationCandidate`, `Incident`, and `IncidentStatusTransition` in PostgreSQL. Alembic owns the production schema. API tests also create the same metadata in temporary SQLite databases for isolation.

### Detection Engine

**Status: foundation implemented.** `detection/rules/base.py` defines the contract; `registry.py`
indexes explicit registrations; `engine.py` evaluates only relevant rules. `defaults.py` registers
only `LISTENER_OPENED`; raw process lifecycle is not an automatic alert. Ingestion persists matches
in the authoritative outer transaction. Detection is not an Incident.

### Risk Scoring

**Status: foundation implemented.** Every rule match carries a deterministic contribution persisted on its Detection. `calculate_risk_score()` sums results and clamps at 100. The Candidate strategy separately sums unique related Detection contributions and clamps at 100. Neither is malware probability or a persisted device-level risk aggregate.

### Correlation Engine

**Status: Milestone 5A foundation implemented.** `PROCESS_LISTENER_ACTIVITY` uses a raw
`process.started` Event plus `LISTENER_OPENED`. Polling identity uses aware `started_at`; realtime
identity uses promoted boot ID and kernel start boottime. The default inclusive window is 300
seconds; multiple eligible identities remain ambiguous. A nested savepoint isolates correlation
failure from Event/Detection evidence. Correlation is neither Incident nor attack conclusion.

### Detection

**Status: implemented.** `models/detection.py` stores the source Event FK, Device FK, rule, timestamp, severity, score contribution, reason, and evidence UUIDs. Alembic `0003_detection_foundation` owns the table. `models/correlation.py` stores Candidate metadata and Candidate-to-Detection/Event evidence relations under `0004_correlation_foundation`; a Candidate is not an Incident.

### Incident

**Status: Milestone 6A foundation implemented.** `models/incident.py` defines `Incident` (with status/disposition lifecycle, sliding-window evidence timestamps, advisory-lock-based promotion, and optimistic-locking `version` column) and `IncidentStatusTransition` (audit trail). `incident/policies.py` defines `IncidentPromotionPolicy` and `IncidentPolicyRegistry`. `services/incident.py` hosts `IncidentService` with the full promotion pipeline. Alembic `0005_incident_foundation` owns the schema. No production promotion policy for `PROCESS_LISTENER_ACTIVITY` was introduced. `PROCESS_LISTENER_ACTIVITY` remains low confidence, score 5, and does NOT automatically create an Incident.

### AI Investigator

**Status: removed from the roadmap.** No AI provider, prompt, model, endpoint, dependency, or stored analysis is present on `main`.

### Developer launcher

**Status: implemented.** `tools/launcher/` packages the dependency-free `aegisx` command. It owns
Compose/API/agent startup and maintenance. Read-only operator commands do not start services,
run migrations, acquire the run lock or request sudo. Realtime check/status bypass Compose and
PostgreSQL; enable/disable use explicit consent, fixed safe paths, hash/capability/probe validation,
transactional rollback, and polling baseline handoff. Normal runtime remains unprivileged.

`service.py` owns fixed `aegisx.service` validation, provisioning, lifecycle and journal access.
`service_worker.py` runs prepared interpreters without boot-time sync; SIGTERM takes the runtime
cleanup path and unexpected child exits trigger bounded systemd restart. Installer consent and
account linger are separate from realtime consent; no new capabilities or response execution.

### Data retention

**Status: foundation implemented.** `maintenance/retention_policy.py` classifies ten trusted Event
types and exact sources under policy version 2 and fails closed for unknown combinations. `RetentionService` reports aggregate
volume and prunes expired unprotected Event/Detection chains in transactions of at most 1,000 Events.
Direct and Detection-mediated Candidate/Incident evidence is excluded. Age uses server-controlled
`ingested_at`; cutoff equality is expired. Maintenance is explicit only: there is no scheduler,
Candidate/Incident deletion, or `VACUUM FULL`. This server policy is separate from endpoint-local
journal retention.

### CLI-first operator interface

**Status: merged into main and installed, 2026-10-23.** `tools/launcher/operator.py` runs a
prepared ordinary-user API interpreter, no dependency installation or captured watch
output. `operator/cli.py` validates/prints commands; `operator/query.py` owns explicit
SQL projections, filters, stable timestamp/UUID ordering and bounded pages.
`operator/repository.py` preserves existing aggregate/evidence queries;
`operator/runtime.py` preserves bounded local heartbeat validation. No schema migration.

Public commands: `status`, `devices`, `events`, `detections`, `candidates`, `incidents`,
`show <kind> <uuid>`, `watch`. Lists use50default/200max and SQL offset/filtering;
JSON is version1, watch is sampled NDJSON. Details link Event/Detection/Candidate
IDs and Incident audit transitions, capped200 with `has_more` metadata. Status
retains evidence-backed active Incident filtering and inclusive24hour rule groups,
enrollment/recency distinction and missing/stale local runtime warnings.

Textual, the console executable/app and UI-only tests are removed; repository/runtime
and PostgreSQL evidence tests remain. Human text escapes controls; output excludes
token digests and raw Event data/metadata. Missing DB is a nonzero failure, not an
empty safe verdict. `run` logs headlessly, Ctrl+C cleans owned processes; `--no-ui`
is a deprecated compatibility no-op. Engine/workflow/privileges are unchanged.

### Notification / UI

**Status: not implemented.** There is no WebSocket route, desktop notification adapter, Next.js package, or UI code. `apps/web/README.md` is documentation only.

## 4. Most complete real execution flow

The most complete implemented flow is one agent collection cycle through PostgreSQL persistence.

1. `apps/agent/src/aegisx_agent/cli.py` — `main()` parses collection and local maintenance commands
   and constructs `AgentSettings`.
2. `apps/agent/src/aegisx_agent/runner.py` — `collect_once()` loads/creates `identity.json`, loads `credentials.json`, and opens `outbox.sqlite3` under the configured state directory.
3. `runner.py` — `SystemCollector`, `ProcessCollector`, and `NetworkCollector` read current OS state and return one or more `Observation` values.
4. `apps/agent/src/aegisx_agent/events.py` — `normalize_observation()` adds event UUID, UTC timestamp, and schema version.
5. `apps/agent/src/aegisx_agent/local_store.py` and `outbox.py` — the async adapter commits every
   normalized Event as `PENDING` before network access. Quota pressure may remove only expired
   `ACKED` rows allowed by policy; otherwise the complete incoming batch is rejected and coverage is
   marked degraded. There is no silent oldest-row eviction.
6. If credentials are missing, `runner.py` builds `DeviceProfile`; `AegisXClient.register()` sends it to `POST /api/v1/devices/register`.
7. `apps/api/src/aegisx_api/schemas/device.py` validates the registration body. `register_device()` in `api/devices.py` creates a random token, stores only its SHA-256 digest in `Device`, commits, and returns the plaintext token once.
8. `apps/agent/src/aegisx_agent/credentials.py` — `save_credentials()` stores device ID/token locally with mode `0600`.
9. `runner.py` reads oldest outbox batches. `AegisXClient.send_events()` sends JSON plus `Authorization: Bearer <token>` to `POST /api/v1/telemetry/events`.
10. `apps/api/src/aegisx_api/api/dependencies.py` — `get_database_session()` yields an `AsyncSession`; `get_current_device()` hashes the bearer token, queries an active Device, and performs `compare_digest` before accepting it.
11. `apps/api/src/aegisx_api/schemas/event.py` — `EventBatchRequest` and the discriminated `TelemetryEvent` union validate the complete body before handler execution.
12. `apps/api/src/aegisx_api/services/telemetry_ingestion.py` — the service skips duplicate UUIDs, maps new Events, invokes the Detection Engine, sets device `last_seen_at`, flushes Event/Detection evidence, runs correlation in a nested savepoint, and commits the authoritative outer transaction. After a successful outer commit it logs bounded strategy/device/outcome metadata; a correlation-only failure leaves Event/Detection evidence committed without logging raw event IDs or payloads.
13. The API returns HTTP 202 with counts. `_deliver_batch()` in the agent acknowledges accounted event IDs, leaving zero pending rows on full success.
14. Network/timeout/429/5xx errors leave events pending. 400/422 responses recursively split batches and move isolated single bad events to quarantine. 401/403 propagate without deleting queued evidence.

## 5. FastAPI architecture

| Item | Source and symbol | Actual behavior |
|---|---|---|
| Entry point | `apps/api/src/aegisx_api/main.py: app` | Module-level ASGI app returned by `create_app()`; Uvicorn imports this object. |
| Application factory | `main.py: create_app()` | Resolves settings, configures logging, constructs engine/session factory in `app.state`, includes root router. |
| Router registration | `api/router.py: router` | Includes health directly and device/telemetry routers under `/api/v1`. |
| Dependency injection | `api/dependencies.py` | Request-state session factory and bearer-authenticated Device dependencies. |
| Configuration | `config.py: Settings`, `get_settings()` | Pydantic Settings reads `.env`/aliases; cached only when factory receives no explicit settings. |
| Logging | `logging.py: configure_logging()` | Configures structlog JSON processors globally. Route code currently emits no explicit structured application events. |
| Health | `api/health.py: liveness()`, `readiness()` | Liveness is process-only; readiness executes `SELECT 1` and converts every exception to HTTP 503. |
| Exception handling | Route-local only | Registration maps `IntegrityError` to 409; auth maps failure to 401; readiness maps failures to 503. No global exception handler/error envelope exists. |
| Lifespan | Implemented | FastAPI shutdown awaits disposal of `app.state.engine`. |

## 6. Database implementation

- `compose.yaml` runs the fully qualified `docker.io/library/postgres:17-alpine` image so
  non-interactive rootless Podman never requires short-name registry selection. It binds only
  `127.0.0.1`, persists a named volume, mounts an SELinux-compatible read-only init directory,
  health-checks with `pg_isready`, limits memory to 256 MiB, and applies `no-new-privileges`.
- `Settings.database_url` defaults to `postgresql+asyncpg://...`; secrets are development defaults in `.env.example`.
- `db/session.py` uses `create_async_engine(..., pool_pre_ping=True)` and `async_sessionmaker(..., expire_on_commit=False)`. `session_scope()` exists but is currently unused; request sessions come from `get_database_session()`.
- `Device` has identity/platform fields, unique token digest, active flag, timestamps, and a one-to-many Event relationship.
- `Event` has envelope fields, JSON payload/metadata, process fields, network fields, and device/time/process/network indexes.
- `ConsoleRepository` owns read-only console queries. `register_device()` still accesses SQLAlchemy
  directly, while `TelemetryIngestionService` owns transactional telemetry/detection/correlation
  persistence; neither write path has a repository abstraction.
- `0001` through `0006` create Device/Event, network indexes, Detection, Candidate, Incident, and
  retention support. `0007_realtime_process_identity` adds nullable boot/start/kernel-time promoted
  columns and indexes without backfilling legacy polling evidence.
- Fast persistence/API tests use SQLite. Marked integration tests require
  `AEGISX_TEST_POSTGRES_URL` and validate registration, authenticated ingestion, promoted fields,
  Candidate evidence/idempotency, console aggregation, and cleanup against PostgreSQL after
  Alembic migration. The test session refuses the exact development database name `aegisx`; use a
  separately created test database.

## 7. Agent implementation

| Capability | Status | Files / symbols |
|---|---|---|
| Base collector abstraction | Implemented | `collectors/base.py: Collector`; only `collect()`, no start/stop lifecycle. |
| SystemCollector | Implemented | `collectors/system.py: SystemCollector.collect()`. |
| ProcessCollector | Implemented for starts/exits/resources | `collectors/process.py`; atomic persisted `(PID, create_time)` baseline, bounded detail output with a complete identity scan, and conservative permission/race handling. First scan is baseline-only. |
| NetworkCollector | Implemented for observations/transitions | `collectors/network.py`; TCP/UDP listener/connection observations, endpoint-presence opened/closed comparison, optional PID attributes, atomic baseline, and bounded output. |
| Realtime process source | Implemented | `realtime/` and `components/ebpf-helper/`; explicit consent, CO-RE process-leader fork/exec/exit, boot-scoped identity, durable ACK, coverage gaps, polling fallback, and restart. |
| FileCollector | Not implemented | No source file/class. |
| ServiceCollector | Not implemented | No source file/class. |
| WifiCollector | Not implemented | No source file/class. |
| Normalization | Implemented | `events.py: normalize_observation()`. |
| API client | Implemented | `api_client.py: AegisXClient`; async register/send/HTTP classification. |
| Local Event journal | Implemented | `local_store.py: LocalTelemetryStore`, `outbox.py: AsyncLocalTelemetryStore`; schema-v3 private SQLite journal with global ordering, delivery states, checksums, retention, quota, verification, reporting, and coverage gaps. |
| Device identity | Implemented | `identity.py: load_or_create_identity()`; stable UUID, exclusive mode-0600 creation. |
| Credentials | Implemented | `credentials.py`; Pydantic model and no-follow mode-0600 write. |
| Continuous operation | Implemented | `service.py`; independent capture/delivery workers plus one realtime coordinator, bounded network backoff and helper restart. |
| systemd | Not implemented | No unit, installer, or lifecycle integration. |

## 8. Architectural divergences

| Classification | Divergence | Assessment |
|---|---|---|
| A | Notifications, UI, response execution, and later detection packs are absent. | Expected roadmap state; do not infer them from the current foundation. AI has been removed rather than deferred. |
| A | File/service/Wi-Fi/DNS/authentication/LAN telemetry is absent. | Dependencies for later detection packs are not built. |
| B | `runner.py: collect_once()` combines identity, credentials, collector orchestration, queueing, registration, delivery, and error policy. | Working but already broad; should be reviewed before more agent subsystems accumulate. |
| C | Snapshot collectors retain synchronous `collect()` while realtime uses a separate source/coordinator contract. | Intentional separation: polling and kernel streams have different lifecycle/backpressure semantics. |
| C | Agent transport models are flexible while API models are discriminated/typed. | Reasonable trust-boundary validation, but agent can queue invalid events that API later quarantines. |
| C | SQLite outbox uses one connection behind an async adapter rather than a native async driver. | Disk calls no longer block the event loop and remain serialized; one slow SQLite call still delays later outbox calls by design. |
| C | Network transitions identify endpoint presence, not kernel socket objects or process incarnations. | PID/create-time visibility is insufficient for stronger attribution; duplicate endpoints suppress arbitrary opened attribution. |
| C | Most API tests use `Base.metadata.create_all()` with SQLite. | Useful unit isolation; the core flow now also has real PostgreSQL integration coverage. |
| C | The correlation model relationship test reads objects held in the same SQLAlchemy identity map. | Constraints and PostgreSQL integration are covered, but an independent fresh-session ORM round-trip test is deferred. |
| C | Correlation persists a generic hardcoded reason for the first strategy. | Future strategy-specific reasons need a result-level reason contract; operational logs are now bounded and payload-free. |
| D | Device token loss cannot self-recover: re-registration conflicts on unique external ID and there is no rotation/re-enrollment flow. | Operational gap that should be designed before wider deployment. |

## 9. Learning map

| Concept | Implemented? | File | What to understand |
|---|---|---|---|
| FastAPI | Yes | `apps/api/src/aegisx_api/main.py` | How an ASGI app is constructed and imported by Uvicorn. |
| Application factory | Yes | `main.py: create_app()` | How settings and shared database objects enter app state. |
| Router | Yes | `api/router.py` | How route groups and prefixes compose. |
| HTTP request | Yes | `api/devices.py`, `api/telemetry.py` | FastAPI parameter parsing, dependencies, status codes, response models. |
| Pydantic | Yes | `schemas/*.py`, agent `events.py` | Validation models, bounds, literals, discriminated unions, serialization. |
| Configuration | Yes | API `config.py`, agent `config.py` | Environment aliases, defaults, constraints, cached API settings. |
| Logging | Partial | API/agent `logging.py`, agent `service.py`, API `telemetry_ingestion.py` | JSON processors, agent cycle events, and post-commit bounded correlation outcomes. |
| PostgreSQL | Yes | `compose.yaml` | Container configuration, health, volume, loopback exposure. |
| SQLAlchemy | Yes | API `db/`, `models/` | Declarative mappings, engine/session factory, relationships, indexes. |
| Async | Yes | API routes/client/runner | Async HTTP/database I/O; synchronous SQLite internals run off-loop behind `AsyncOutbox` serialization. |
| Session | Yes | `api/dependencies.py: get_database_session()` | One async session dependency shared within a request dependency graph. |
| Model | Yes | `models/device.py`, `models/event.py` | Relational identity, fields, constraints, relationships. |
| Migration | Yes | `alembic/env.py`, `alembic/versions/` | Explicit schema evolution independent from application startup. |
| Device | Yes | model/schema/registration route; agent identity/credentials | Difference between external UUID, database UUID, token, and digest. |
| Event | Yes | agent `events.py`, API `schemas/event.py`, `models/event.py` | Flexible observation, normalized envelope, typed validation, persistence. |
| Collector | Partial domains | agent `collectors/` | Polling host state through injectable OS boundaries. |
| Normalizer | Yes | agent `events.py: normalize_observation()` | Adds transport identity/time/version; does not validate domain payload. |
| Ingest | Yes | `api/telemetry.py: ingest_events()` | Authentication, idempotency, mapping, commit, response counts. |
| Validation | Yes for five events | `schemas/event.py` | Discriminator selects the correct payload model before handler logic. |
| Detection | Foundation | `detection/`, `services/telemetry_ingestion.py`, `models/detection.py` | Pure rules, indexed selection, result mapping, and same-transaction persistence. |
| Correlation | Foundation | `correlation/`, `services/correlation.py`, `models/correlation.py` | Deterministic, bounded process/listener Candidate creation; not an Incident or attack conclusion. |
| Incident | Foundation (6A) | `models/incident.py`, `incident/policies.py`, `services/incident.py` | Promotion policy abstraction, advisory-lock serialization, sliding-window grouping, status/disposition lifecycle. |
| Developer launcher | Yes | `tools/launcher/`, `scripts/install-aegisx` | Repository discovery, Compose fallback, migrations, readiness gating, process supervision, and safe cleanup. |
| WebSocket | No | None | No realtime server implementation. |
| AI | Removed | None | AI Investigator is not on the active roadmap. |

## 10. Recommended reading order

1. `apps/agent/src/aegisx_agent/runner.py` — orchestration overview.
2. `apps/agent/src/aegisx_agent/events.py` — observation-to-event boundary.
3. `apps/agent/src/aegisx_agent/collectors/system.py`, then `process.py`, then `network.py`.
4. `apps/agent/src/aegisx_agent/outbox.py` and `api_client.py` — reliability and transport.
5. `apps/api/src/aegisx_api/main.py` and `api/router.py` — backend entry and routing.
6. `apps/api/src/aegisx_api/api/dependencies.py` — sessions and authentication.
7. `apps/api/src/aegisx_api/schemas/event.py` — authoritative ingest validation.
8. `apps/api/src/aegisx_api/api/telemetry.py` — request-to-database mapping.
9. `apps/api/src/aegisx_api/models/device.py` and `models/event.py`.
10. The eight revisions under `apps/api/alembic/versions/`, ending at
    `0008_realtime_check_names.py`; this last revision repairs names without replacing evidence.
11. Corresponding tests under `apps/agent/tests/` and `apps/api/tests/` to see guaranteed behavior.
