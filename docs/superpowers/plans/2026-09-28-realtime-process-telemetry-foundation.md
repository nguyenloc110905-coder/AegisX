# Realtime Process Telemetry Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add truthful near-realtime Linux process lifecycle evidence with durable local journaling, explicit coverage gaps, polling reconciliation, bounded privilege, and no automatic response behavior.

**Architecture:** A Rust helper loads CO-RE eBPF programs for process-leader fork/exec/exit and sends a bounded versioned protocol over an inherited Unix socketpair. The unprivileged Python agent validates, normalizes, and commits records to SQLite before acknowledging them, while polling remains a reconciliation/fallback source. The API persists promoted kernel identity, evaluates only meaningful detections, and correlates listener detections with authoritative process Events.

**Tech Stack:** Python 3.12, asyncio, Pydantic v2, SQLite, FastAPI, SQLAlchemy 2, PostgreSQL 17, Alembic, Rust, libbpf/libbpf-rs, C eBPF CO-RE, pytest, Ruff, strict mypy, Cargo fmt/clippy/test.

**Spec:** `docs/superpowers/specs/2026-09-28-realtime-process-telemetry-foundation-design.md`

## Global Constraints

- Implement process lifecycle observation only; do not add kill, block, quarantine, endpoint isolation, Decision/Policy, Response, AI, notification, web UI, network eBPF, packet capture, or new attack rule packs.
- Realtime support requires Linux kernel `>=5.8`, readable `/sys/kernel/btf/vmlinux`, ring buffer support, required typed tracepoints/task fields, a successful verifier probe, and little-endian `x86_64` or `aarch64`.
- Canonical identity is exactly `(boot_id, tgid, process_start_boottime_ns)`; PID alone is never realtime identity.
- The helper protocol is version `1`, magic `AGXR`, `SOCK_SEQPACKET`, maximum packet size `16 KiB`, strictly increasing `u64` sequence, and maximum `10_000` unacknowledged records.
- Protocol integers use network byte order; ACK means every lifecycle record through that sequence is durably committed while intervening health/control messages were successfully processed.
- Default ring size is `8 MiB`; allowed values are powers of two from `1 MiB` through `64 MiB`.
- Heartbeat defaults to `5s`; startup timeout `10s`; restart backoff is bounded from `5s` through `300s`.
- The agent must commit accepted records locally before helper ACK or network delivery; loss and unknown coverage are explicit, never silently sampled.
- `AEGISX_REALTIME_MODE` defaults to `off` until an explicit consent receipt exists; supported values are `off`, `auto`, and `required`.
- Never auto-grant `CAP_SYS_ADMIN`; unsafe helper paths, symlinks, ownership, modes, hashes, and unsupported capability sets fail closed.
- Keep the terminal console bounded and refresh-driven; do not add a default raw live-tail.
- Preserve existing Event/Detection/CorrelationCandidate/Incident transaction boundaries and accepted 6A semantics.
- Preserve user-owned `docs/cau-hoi-trien-khai-thuc-te.md`; never stage or commit it.
- All privileged host tests use harmless local processes owned by the test user and must never attack, persist, change firewall rules, or execute response actions.

## Review Focus

- A valid helper record arriving while the initial polling snapshot is slow must be journaled immediately and acknowledged only after SQLite commit; Task 4 tests this.
- PID reuse within one boot and across reboot must produce distinct identities without false duplicate suppression; Tasks 1 and 4 test this.
- Ring loss, sequence discontinuity, helper death, malformed frames, and local-store failure must create/coalesce truthful gaps and enter fallback without inventing transitions; Tasks 2–5 test this.
- Removing score-zero `PROCESS_STARTED` detections must not break `PROCESS_LISTENER_ACTIVITY` or inflate its score; Task 7 tests this on SQLite and PostgreSQL.
- Enabling realtime on an unsupported or unsafe host must leave polling and existing evidence intact, grant no broad privilege, and return a precise diagnostic; Tasks 8–10 test this.

---

### Task 1: Kernel lifecycle domain and deterministic normalization

**Files:**
- Create: `apps/agent/src/aegisx_agent/realtime/__init__.py`
- Create: `apps/agent/src/aegisx_agent/realtime/types.py`
- Create: `apps/agent/src/aegisx_agent/realtime/normalization.py`
- Create: `apps/agent/tests/realtime/test_normalization.py`
- Modify: `apps/agent/src/aegisx_agent/events.py`
- Modify: `apps/agent/tests/test_runner.py`

**Interfaces:**
- Consumes: existing `Observation`, `NormalizedEvent`, and agent external device identity.
- Produces: `ProcessIdentity(boot_id: UUID, tgid: int, process_start_boottime_ns: int)`, `KernelEventKind`, `KernelLifecycleRecord`, `ClockAnchor`, `kernel_event_uuid(external_device_id: str, record: KernelLifecycleRecord) -> UUID`, and `normalize_kernel_record(...) -> NormalizedEvent`.

- [ ] **Step 1: Write failing normalization tests.** Cover exact UUIDv5 vectors, fork/exec/exit event names and payloads, multiple execs for one identity, same PID with a new start time, changed boot ID, thread/non-positive identifier rejection, aware UTC conversion, and a wall-clock drift over `2s` returning a `CLOCK_DISCONTINUITY` result instead of changing identity.
- [ ] **Step 2: Run the focused test and confirm RED.** Run `uv run --project apps/agent pytest apps/agent/tests/realtime/test_normalization.py -q`; expect import/behavior failures because the realtime domain does not exist.
- [ ] **Step 3: Implement immutable domain types and normalization.** Use `UUIDv5(AEGISX_KERNEL_EVENT_NAMESPACE, external_device_id|boot_id|kind|tgid|process_start_boottime_ns|event_boottime_ns)`. Map fork to `process.started`, exec to `process.exec_observed`, and exit to `process.exited`; preserve raw nanosecond identity fields and never treat exec as start.
- [ ] **Step 4: Permit deterministic IDs without changing polling behavior.** Add an optional explicit `event_id`/timestamp normalization path while leaving `normalize_observation()` UUIDv4 behavior unchanged for existing collectors.
- [ ] **Step 5: Run GREEN and static checks.** Run the focused test, existing runner/process tests, Ruff on changed files, and strict agent mypy; all must pass.
- [ ] **Step 6: Commit.** Commit only Task 1 files as `feat(agent): define realtime process event identity`.

### Task 2: Versioned helper protocol and source boundary

**Files:**
- Create: `components/ebpf-helper/protocol/golden-v1.json`
- Create: `apps/agent/src/aegisx_agent/realtime/protocol.py`
- Create: `apps/agent/src/aegisx_agent/realtime/source.py`
- Create: `apps/agent/tests/realtime/test_protocol.py`
- Create: `apps/agent/tests/realtime/test_source.py`

**Interfaces:**
- Consumes: Task 1 `KernelLifecycleRecord` and `ProcessIdentity`.
- Produces: `HelperMessageType`, typed `HelloMessage`, lifecycle/health/fatal messages, `decode_packet(packet: bytes) -> HelperMessage`, `encode_control_message(...) -> bytes`, `RealtimeProcessSource.start()`, `receive()`, `acknowledge(sequence: int)`, and `stop()`.

- [ ] **Step 1: Add shared v1 golden vectors and failing Python tests.** Pin header byte order, `AGXR`, version `1`, all message enums, maximum `16 KiB`, canonical JSON, ACK, shutdown request, and representative HELLO/FORK/EXEC/EXIT/HEALTH/FATAL packets.
- [ ] **Step 2: Add malformed-input tests.** Reject bad magic/version/type/length, oversized/truncated packet, invalid UTF-8/JSON/schema, unknown fields, sequence zero/backward/duplicate/overflow, boot/session mismatch, invalid identity, and FATAL payloads containing unbounded text.
- [ ] **Step 3: Run protocol/source tests and confirm RED.** Run both new test modules; expect missing-module failures.
- [ ] **Step 4: Implement strict codec and async source.** Read exactly one `SOCK_SEQPACKET` packet at a time, use an inherited fixed FD and absolute helper path, enforce the environment/FD allowlist, invoke no shell, expose typed messages only, and make malformed input terminate the source session.
- [ ] **Step 5: Run GREEN, Ruff, and strict mypy.** Include a fake socket/helper test proving stdout is not the protocol and no TCP/UDP listener is opened.
- [ ] **Step 6: Commit.** Commit as `feat(agent): add bounded realtime helper protocol`.

### Task 3: Local journal schema v3 and durable coverage reporting

**Files:**
- Modify: `apps/agent/src/aegisx_agent/local_types.py`
- Modify: `apps/agent/src/aegisx_agent/local_store.py`
- Modify: `apps/agent/src/aegisx_agent/outbox.py`
- Modify: `apps/agent/src/aegisx_agent/local_policy.py`
- Create: `apps/agent/src/aegisx_agent/coverage.py`
- Modify: `apps/agent/tests/test_local_store.py`
- Modify: `apps/agent/tests/test_local_policy.py`
- Modify: `apps/agent/tests/test_outbox.py`
- Create: `apps/agent/tests/test_coverage.py`

**Interfaces:**
- Consumes: Task 1 `NormalizedEvent`, new source `process_ebpf`, and existing polling source `process_collector`.
- Produces: schema version `3`, expanded `CoverageGapCategory`, `CoverageGap`, `classify_event(event_type: str, source: str) -> EventPriority`, `LocalTelemetryStore.enqueue_batch(events)`, `open_gap(...)`, `close_gap(...)`, `unreported_closed_gaps()`, `mark_gap_reported(...)`, and `CoverageReporter.flush(store) -> int`.

- [ ] **Step 1: Write schema migration RED tests.** Prove v2→v3 preserves sequence, hashes and delivery states; adds nullable unique `reported_event_id` and `reported_at`; rollback leaves v2 readable; newer versions still fail closed.
- [ ] **Step 2: Write coverage lifecycle RED tests.** Cover open/coalesce/close, known and unknown drop counts, exactly-one deterministic `telemetry.coverage_gap` Event, enqueue failure retry, ACK independence, sidecar recovery, and the `MAX_COVERAGE_GAPS` bound without deleting open/unreported gaps. Pin categories `RING_BUFFER_LOSS`, `HELPER_DISCONNECTED`, `HELPER_PROTOCOL_ERROR`, `REALTIME_UNSUPPORTED`, `REALTIME_PERMISSION_DENIED`, `REALTIME_START_FAILURE`, and `CLOCK_DISCONTINUITY` alongside existing storage/migration categories.
- [ ] **Step 3: Write source-aware retention RED tests.** Realtime process lifecycle is `BULK`/24h, polling transitions remain `SECURITY`/30d, coverage gaps are `SECURITY`/30d, unknown events remain unclassified, and only ACKED expired raw evidence is pressure-prunable.
- [ ] **Step 4: Run focused tests and confirm RED.** Run the four touched/new test modules.
- [ ] **Step 5: Implement schema v3 and reporting.** Migration must be one exclusive transaction. Gap reporting must atomically assign a deterministic Event ID and enqueue it; a server ACK may set delivery state but must not be required to mark the local gap as represented by that Event.
- [ ] **Step 6: Run GREEN and full agent storage checks.** Run focused tests, full agent tests, Ruff, and strict mypy.
- [ ] **Step 7: Commit.** Commit as `feat(agent): persist realtime coverage gaps`.

### Task 4: Realtime coordinator, reconciliation, and truthful fallback

**Files:**
- Create: `apps/agent/src/aegisx_agent/realtime/coordinator.py`
- Create: `apps/agent/src/aegisx_agent/realtime/reconciliation.py`
- Create: `apps/agent/tests/realtime/fakes.py`
- Create: `apps/agent/tests/realtime/test_coordinator.py`
- Create: `apps/agent/tests/realtime/test_reconciliation.py`
- Modify: `apps/agent/src/aegisx_agent/collectors/process.py`
- Modify: `apps/agent/tests/test_process_collector.py`

**Interfaces:**
- Consumes: Task 2 `RealtimeProcessSource`, Task 3 async store/gap methods, and complete `ProcessCollector` snapshots.
- Produces: `RealtimeState`, `CoordinatorStatus`, and `ProcessTelemetryCoordinator.run(stop_event: asyncio.Event) -> None`; polling collector exposes a complete typed snapshot separately from transition emission.

- [ ] **Step 1: Write state-machine RED tests.** Pin valid transitions among `DISABLED`, `STARTING`, `REALTIME_HEALTHY`, `REALTIME_DEGRADED`, `POLLING_BASELINE`, `POLLING_FALLBACK`, and `STOPPING`; immediate journaling before slow startup reconciliation; helper ACK only after store commit; and bounded graceful shutdown.
- [ ] **Step 2: Write degradation RED tests.** Cover missed two heartbeats, helper exit, protocol error, sequence gap, loss-counter increase, boot change, local append failure, restart backoff `5..300s`, `required` runtime exit, and `auto` polling fallback.
- [ ] **Step 3: Write reconciliation RED tests.** Prove initial/first-fallback snapshots are baseline-only; only two later complete polling snapshots prove fallback transitions; realtime plus polling creates no duplicate; snapshot-only unknown process opens a bounded mismatch gap; PID reuse identities remain distinct.
- [ ] **Step 4: Run focused tests and confirm RED.** Run the new realtime coordinator/reconciliation tests plus existing process collector tests.
- [ ] **Step 5: Implement coordinator and snapshot adapter.** Helper lifecycle records are authoritative while healthy. Polling must never manufacture a realtime transition, and stale state may be removed only after a complete snapshot or proved exit.
- [ ] **Step 6: Run GREEN, Ruff, and strict mypy.** Include cancellation during SQLite work and shutdown timeout tests.
- [ ] **Step 7: Commit.** Commit as `feat(agent): coordinate realtime and polling process telemetry`.

### Task 5: Agent configuration and continuous service integration

**Files:**
- Modify: `apps/agent/src/aegisx_agent/config.py`
- Modify: `apps/agent/src/aegisx_agent/runner.py`
- Modify: `apps/agent/src/aegisx_agent/service.py`
- Modify: `apps/agent/src/aegisx_agent/cli.py`
- Create: `apps/agent/src/aegisx_agent/realtime/install_state.py`
- Modify: `apps/agent/tests/test_config.py`
- Modify: `apps/agent/tests/test_runner.py`
- Modify: `apps/agent/tests/test_service.py`
- Modify: `apps/agent/tests/test_cli.py`

**Interfaces:**
- Consumes: Task 4 coordinator and Task 3 outbox/reporter.
- Produces: validated realtime settings, `resolve_realtime_mode(settings, receipt)`, one long-lived coordinator per agent run, status snapshots, and polling-only compatibility for `collect-once`.

- [ ] **Step 1: Write config RED tests.** Pin `off|auto|required`, numeric bounds from Global Constraints, absolute non-symlink helper path rules, explicit environment override, default-off without receipt, and auto only with a valid versioned receipt.
- [ ] **Step 2: Write service RED tests.** Prove one helper session survives multiple delivery cycles, network backoff does not pause local capture, pending events flush in order, storage failure degrades coverage, and required-mode failure returns non-zero after cleanup.
- [ ] **Step 3: Run focused tests and confirm RED.** Run config, runner, service and CLI tests.
- [ ] **Step 4: Refactor capture from delivery cadence.** Keep API delivery batching/retry semantics, but run the coordinator independently so a slow/offline server cannot stop kernel ingestion. Keep `collect-once` polling-only unless an explicit test source is supplied.
- [ ] **Step 5: Implement install receipt resolution and bounded structured logs.** Logs contain state/category/count/session identifiers but never token, raw frame, command line, verifier dump, or Event payload.
- [ ] **Step 6: Run GREEN and full agent verification.** Run all agent tests, Ruff format/check, and strict mypy.
- [ ] **Step 7: Commit.** Commit as `feat(agent): integrate realtime process coordinator`.

### Task 6: API event schemas, promoted identity, and Alembic 0007

**Files:**
- Modify: `apps/api/src/aegisx_api/schemas/event.py`
- Modify: `apps/api/src/aegisx_api/models/event.py`
- Modify: `apps/api/src/aegisx_api/services/telemetry_ingestion.py`
- Create: `apps/api/alembic/versions/0007_realtime_process_identity.py`
- Modify: `apps/api/tests/test_telemetry_api.py`
- Modify: `apps/api/tests/test_models.py`
- Modify: `apps/api/tests/test_migrations.py`
- Modify: `apps/api/tests/integration/test_postgres_ingestion.py`

**Interfaces:**
- Consumes: Task 1 payload contract.
- Produces: discriminated `ProcessExecObservedEvent`, `TelemetryCoverageGapEvent`, nullable Event columns `process_boot_id`, `process_start_time_ns`, `kernel_event_time_ns`, and round-trip mapping in `_map_event()`.

- [ ] **Step 1: Write schema RED tests.** Cover valid realtime and legacy polling process events, malformed/missing canonical identity, bounds for names/times/counts, aware timestamps, nullable exit code/signal, and coverage-gap enum/recovery combinations. Kernel identity fields must be all present or all absent; `process_ebpf` lifecycle and every `process.exec_observed` Event require all three promoted identity fields.
- [ ] **Step 2: Write migration/model RED tests.** Require single head `0007_realtime_process_identity`, nullable legacy rows, non-negative checks, identity query index, and `(source,event_type,ingested_at)` retention index.
- [ ] **Step 3: Write PostgreSQL RED tests.** Validate upgrade/downgrade/upgrade, UUID/BIGINT promoted-field round trip, duplicate UUID idempotency, and coverage Event persistence without Detection.
- [ ] **Step 4: Run focused tests and confirm RED.** Use SQLite tests first and a dedicated non-development `AEGISX_TEST_POSTGRES_URL` for integration.
- [ ] **Step 5: Implement additive schema/model/mapping and migration.** Do not backfill legacy rows and keep envelope schema version `1`.
- [ ] **Step 6: Run GREEN, Ruff, strict mypy, Alembic heads/current, and focused PostgreSQL integration.** No integration skip may be reported as a pass.
- [ ] **Step 7: Commit.** Commit as `feat(api): persist realtime process identity`.

### Task 7: Detection noise, Event-backed correlation, and retention v2

**Files:**
- Modify: `apps/api/src/aegisx_api/detection/defaults.py`
- Modify: `apps/api/src/aegisx_api/correlation/types.py`
- Modify: `apps/api/src/aegisx_api/correlation/strategies/base.py`
- Modify: `apps/api/src/aegisx_api/correlation/strategies/process_listener_activity.py`
- Modify: `apps/api/src/aegisx_api/correlation/engine.py`
- Modify: `apps/api/src/aegisx_api/correlation/registry.py`
- Modify: `apps/api/src/aegisx_api/services/correlation.py`
- Modify: `apps/api/src/aegisx_api/maintenance/retention_policy.py`
- Modify: `apps/api/src/aegisx_api/maintenance/retention_service.py`
- Modify: `apps/api/tests/detection/test_engine.py`
- Modify: `apps/api/tests/correlation/test_process_listener_activity.py`
- Modify: `apps/api/tests/correlation/test_engine.py`
- Modify: `apps/api/tests/maintenance/test_retention_policy.py`
- Modify: `apps/api/tests/maintenance/test_retention_service.py`
- Modify: `apps/api/tests/integration/test_postgres_ingestion.py`
- Modify: `apps/api/tests/integration/test_postgres_retention.py`

**Interfaces:**
- Consumes: Task 6 Events and existing `LISTENER_OPENED` Detection.
- Produces: default registry without `ProcessStartedRule`, `CorrelationEvidence(detections: tuple[Detection, ...], events: tuple[Event, ...])`, listener-triggered `PROCESS_LISTENER_ACTIVITY`, and source-aware server retention policy version `2`.

- [ ] **Step 1: Write Detection RED tests.** New process start/exec/exit and coverage gap persist as Events with zero default Detections; listener-open behavior remains low severity/score `5`; historical `PROCESS_STARTED` rows remain readable.
- [ ] **Step 2: Write correlation RED tests.** A new listener Detection queries authoritative `process.started` Events by same device/PID and inclusive timestamp window; one canonical identity yields one Candidate linking listener Detection plus both Events; multiple eligible identities are ambiguous; old PID reuse outside the window is irrelevant; repeated listeners for one incarnation do not append another Candidate.
- [ ] **Step 3: Write retention RED tests.** Realtime process source is 24h, polling lifecycle 30d, gap 30d, linked evidence protected, and unknown types not auto-deleted.
- [ ] **Step 4: Run focused tests and confirm RED.** Run detection, correlation, retention, ingestion, and PostgreSQL regression modules.
- [ ] **Step 5: Implement evidence container and query boundary.** Trigger the strategy only from `LISTENER_OPENED`; load process Events in `CorrelationService` after Event/Detection flush; keep candidate key, score `5`, confidence `low`, and one-per-incarnation semantics unchanged.
- [ ] **Step 6: Implement retention v2 and remove only default registration.** Do not delete `ProcessStartedRule` class or rewrite historical rows.
- [ ] **Step 7: Run GREEN, full API tests, Ruff, strict mypy, and dedicated PostgreSQL tests.** Verify Event/Detection evidence still commits if correlation fails.
- [ ] **Step 8: Commit.** Commit as `fix(api): retain meaningful realtime security signals`.

### Task 8: Rust helper protocol core and bounded process

**Files:**
- Create: `components/ebpf-helper/Cargo.toml`
- Create: `components/ebpf-helper/Cargo.lock`
- Create: `components/ebpf-helper/build.rs`
- Create: `components/ebpf-helper/src/main.rs`
- Create: `components/ebpf-helper/src/protocol.rs`
- Create: `components/ebpf-helper/src/security.rs`
- Create: `components/ebpf-helper/src/session.rs`
- Create: `components/ebpf-helper/tests/protocol_vectors.rs`
- Modify: `Makefile`

**Interfaces:**
- Consumes: Task 2 golden vectors and inherited FD contract.
- Produces: `aegisx-ebpf-helper` binary that validates startup arguments/environment, sends HELLO/HEALTH/FATAL, accepts contiguous ACK/SHUTDOWN_REQUEST, and bounds unacknowledged records at `10_000`.

- [ ] **Step 1: Write Rust golden-vector and session RED tests.** Cover every shared vector, malformed control packets, sequence overflow, ACK monotonicity, queue bound/backpressure, heartbeat payload, and graceful shutdown.
- [ ] **Step 2: Run `cargo test` and confirm RED.** Expect missing crate/source failures.
- [ ] **Step 3: Implement protocol/session core without BPF attachment.** Use the one inherited socket FD only, canonical JSON bounds, no shell/network/API/database/filesystem state access, environment allowlist, restrictive rlimits, and `no_new_privs` after initialization.
- [ ] **Step 4: Run Cargo format/test/clippy and Python golden tests.** Use `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`; both languages must accept the same vectors.
- [ ] **Step 5: Inspect binary dependencies/sockets in a safe subprocess test.** Assert no listening socket and no accidental HTTP/database dependency.
- [ ] **Step 6: Commit.** Commit as `feat(helper): add bounded realtime protocol process`.

### Task 9: CO-RE eBPF process collector and loss accounting

**Files:**
- Create: `components/ebpf-helper/bpf/process_lifecycle.bpf.c`
- Create: `components/ebpf-helper/bpf/process_lifecycle.h`
- Create: `components/ebpf-helper/src/bpf.rs`
- Create: `components/ebpf-helper/src/probe.rs`
- Create: `components/ebpf-helper/tests/probe.rs`
- Create: `scripts/test-realtime-helper.sh`
- Modify: `components/ebpf-helper/build.rs`
- Modify: `components/ebpf-helper/src/main.rs`
- Modify: `Makefile`

**Interfaces:**
- Consumes: Task 8 session queue and protocol; Task 1 field semantics.
- Produces: CO-RE records for process-leader fork/exec/exit, monotonic ring-loss health counters, compatibility probe output, and embedded BPF object for x86_64/aarch64 helper builds.

- [ ] **Step 1: Add failing probe/record contract tests.** Pin kernel floor, architecture/endian, BTF/ringbuf/tracepoint/task-field checks, power-of-two ring size, exact fixed record layout, and truthful unsupported categories.
- [ ] **Step 2: Add safe privileged integration script.** It must preflight capabilities, create only a short-lived owned process, assert one identity across start/exec/exit, assert threads are filtered, and always detach/clean up. It must refuse to run destructive or remote actions.
- [ ] **Step 3: Implement restricted C hooks and Rust loader.** Attach `sched_process_fork`, `sched_process_exec`, and `sched_process_exit`; filter `pid == tgid`; read only bounded fields; increment loss counter on reserve failure; drop capabilities after load/attach.
- [ ] **Step 4: Run unprivileged build verification.** Build both supported release targets where toolchains exist, run Cargo checks, inspect embedded object/symbols, and verify unsupported probe behavior without elevation.
- [ ] **Step 5: Run supported-host integration with explicit operator consent.** Test a short-lived process, harmless bounded fork/exec load, forced helper kill, constrained ring pressure, CPU/RSS bounds, and confirm Python agent/API remain unprivileged. If capability/host support is absent, record the exact blocker and do not claim privileged verification.
- [ ] **Step 6: Commit.** Commit as `feat(helper): collect process lifecycle with ebpf`.

### Task 10: Consent-driven realtime CLI and installation safety

**Files:**
- Create: `tools/launcher/src/aegisx_launcher/realtime.py`
- Create: `tools/launcher/src/aegisx_launcher/installer.py`
- Modify: `tools/launcher/src/aegisx_launcher/cli.py`
- Modify: `tools/launcher/src/aegisx_launcher/runtime.py`
- Create: `tools/launcher/tests/test_realtime.py`
- Create: `tools/launcher/tests/test_installer.py`
- Modify: `tools/launcher/tests/test_runtime.py`
- Modify: `scripts/install-aegisx`

**Interfaces:**
- Consumes: Task 9 helper/probe artifact and Task 5 consent receipt contract.
- Produces: `aegisx realtime-check`, `realtime-status`, `realtime-enable [--yes]`, and `realtime-disable [--yes]` with no Compose/PostgreSQL requirement for read-only checks.

- [ ] **Step 1: Write CLI RED tests.** Read-only commands never elevate or start Compose; interactive enable has no default selection; noninteractive enable requires `--yes`; polling choice changes nothing; cancel changes nothing.
- [ ] **Step 2: Write installer safety RED tests.** Reject relative/symlink/non-regular/world-writable/wrong-owner paths, hash changes across elevation, missing capability support, `CAP_SYS_ADMIN` requirement, failed attach self-test, and partial install rollback.
- [ ] **Step 3: Write disable RED tests.** Stop helper, remove capabilities/binary/receipt using exact validated targets, preserve SQLite/PostgreSQL/credentials/evidence, and establish baseline-only polling handoff.
- [ ] **Step 4: Run launcher tests and confirm RED.** Run new and existing launcher modules.
- [ ] **Step 5: Implement check/status/enable/disable.** Use argv arrays, fixed install target, root-owned mode checks, post-copy hash verification, exact `CAP_BPF,CAP_PERFMON` grant when probe supports it, bounded diagnostics, and no `curl | sudo` or sudoers modification.
- [ ] **Step 6: Run GREEN, full launcher tests, Ruff, and strict mypy.** Also run install/uninstall in an isolated temporary prefix without privilege.
- [ ] **Step 7: Commit.** Commit as `feat(cli): add consent-driven realtime setup`.

### Task 11: End-to-end proof, documentation, and milestone verification

**Files:**
- Create: `apps/agent/tests/integration/test_realtime_pipeline.py`
- Modify: `apps/api/tests/integration/test_postgres_ingestion.py`
- Modify: `apps/api/tests/integration/test_postgres_retention.py`
- Modify: `.env.example`
- Modify: `docs/aegisx-cli-manual.md`
- Modify: `docs/event-model.md`
- Modify: `docs/agent.md`
- Modify: `docs/correlation-engine.md`
- Modify: `docs/implementation-map.md`
- Modify: `docs/aegisx-system-map.md`
- Modify: `docs/progress.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: Tasks 1–10 complete implementation.
- Produces: evidence of the exact helper→journal→API→PostgreSQL path, operator instructions, limitations, rollback instructions, and final verification record.

- [ ] **Step 1: Add end-to-end fake-helper integration.** Prove exact deterministic UUID/payload, local PENDING before send, duplicate server acceptance, local ACK, coverage gap persistence without Detection, helper loss fallback, and restart recovery without duplicate transitions.
- [ ] **Step 2: Run a real PostgreSQL end-to-end path.** Use a dedicated database guarded by `AEGISX_TEST_POSTGRES_URL`; migrate to head; ingest realtime lifecycle/gap Events; verify promoted fields, correlation, protected retention, and transaction isolation.
- [ ] **Step 3: Run safe supported-host proof when available.** Execute `scripts/test-realtime-helper.sh` only after explicit privilege consent; capture kernel/toolchain/capability versions and exact pass/failure evidence. Absence of a supported host is a release blocker, not a skipped success.
- [ ] **Step 4: Update operator and architecture docs.** Explain Enhanced versus Standard polling in beginner-friendly language, exact permission effects, status fields, data retention, disable behavior, coverage limitations, and that AegisX still observes but does not prevent attacks.
- [ ] **Step 5: Run complete Python verification.** Run API, PostgreSQL integration, agent, launcher tests; Ruff format/check; strict mypy; Alembic heads/current and upgrade/downgrade/upgrade; Compose config; Git whitespace/status. Record exact counts and commands in `docs/progress.md`.
- [ ] **Step 6: Run complete native verification.** Run Cargo fmt/test/clippy/audit, helper release builds, BPF object inspection, Python/Rust golden vectors, and resource/load checks. Record unsupported target/toolchain blockers honestly.
- [ ] **Step 7: Review scope and security boundaries.** Confirm no Incident semantic change, Decision/Response, block/kill/quarantine, network eBPF, attack pack, AI, web UI, notification, token/helper leakage, or raw live-tail was introduced.
- [ ] **Step 8: Commit documentation/verification evidence.** Commit as `docs: verify realtime process telemetry foundation`; push only after all mandatory supported-host and dedicated-PostgreSQL gates pass.

## Execution order and stop conditions

Execute Tasks 1–11 strictly in order because later interfaces depend on earlier commits. Review each task diff and fresh verification output before starting the next task.

Stop instead of guessing if implementation requires any of the following:

- changing canonical process identity or Event truth semantics;
- granting `CAP_SYS_ADMIN` or elevating the whole Python agent;
- silently dropping/sampling lifecycle evidence;
- changing accepted Incident semantics or Event/Detection transaction authority;
- adding automatic response behavior;
- weakening helper path/hash/ownership checks;
- treating a missing privileged-host or PostgreSQL test as a pass.
