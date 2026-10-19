# Persistence Evidence Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Finish a submission-ready Linux persistence-observation slice with trustworthy evidence, two explainable rules and a harmless end-to-end demonstration.

**Architecture:** A new native read-only helper scans fixed systemd/cron configuration roots inside a verified system sandbox. The unprivileged agent compares validated snapshots and commits baseline revisions with Events atomically in its existing journal. Existing ingestion, rule registry, PostgreSQL and terminal drill-down consume the resulting evidence without Incident/response changes.

**Tech Stack:** Rust/libc/serde/SHA-256, systemd Unix sockets and sandboxing, Python/Pydantic, SQLite schema v4, FastAPI/SQLAlchemy/PostgreSQL, pytest, Ruff, strict mypy.

**Spec:** `docs/superpowers/specs/2026-10-09-persistence-evidence-foundation-design.md` (approved in chat on 2026-10-09).

## Global Constraints

- Native root-owned helper separate from the eBPF binary; agent/API/console never gain root.
- Roots: `/etc/systemd/system`, `/etc/crontab`, `/etc/cron.d`; no arbitrary caller paths.
- systemd services/timers/drop-ins/dependency links; cron system file/immediate entries only.
- No symlink target reads, raw configuration, command text, credentials, guessed PID or activation claims.
- `CAP_DAC_READ_SEARCH` only; no ambient capabilities. Block `open_by_handle_at`, `linkat`, mount/namespace changes, file mutations and external networking.
- Private filesystem view exposes declared roots, fixed runtime dependencies, boot ID and socket directory only; block host home/credential reads.
- Defaults: cadence 30 s, scan timeout 5 s, entries 4096, file 256 KiB, aggregate reads 16 MiB, response 4 MiB, depth 4, helper memory 128 MiB, one client/scan at a time.
- Unsupported sandbox fails closed; never add SYS_ADMIN or an unsandboxed fallback.
- First scan/reboot/recovery baseline emits no configuration-transition Event. Same-boot resume requires age <= twice cadence and uninterrupted eligibility.
- Local schema v3 -> v4; atomic baseline/Event admission, deterministic UUIDv5, existing FULL durability/quota/retry/checksum preserved.
- Three `persistence.config_{added,changed,removed}_observed` types, source `persistence_snapshot`.
- Local/server retention policy version 3: new Events SECURITY/30-day acknowledged retention; existing protection and unknown-type behavior unchanged.
- Added/changed rules low/5; removed observations have no initial Detection. Incident 6A and production promotion policy remain unchanged.
- No AI, new UI, response/blocking, user autostart, inotify/audit attribution or later packs.
- Preserve existing user manual typo, realtime-spec whitespace and untracked deployment questions. Stage explicit paths/hunks only.

## Review Focus

- Empty but valid scope versus missing/inaccessible scope: only genuine complete enumeration can prove removal (Tasks 1, 3).
- Socket activation/startup environment: a forged peer or preload value cannot turn the helper into a root command service (Task 2).
- Bound equality and aggregate limits: exactly 256 KiB is admissible; one extra byte invalidates scope, never silent truncation (Task 1).
- Crash/retry and another SQLite writer: baseline cannot advance before evidence commits or bless stale quota usage (Task 3).
- Harmless administration: a new unit/link must stay low and must not imply enabled/running, malware or an Incident (Tasks 4, 6).

## Task 1: Snapshot contract and native fixed-root scanner

**Files:** Create `components/persistence-helper/{Cargo.toml,Cargo.lock,src/main.rs,src/types.rs,src/scanner.rs,src/protocol.rs}` and `apps/agent/src/aegisx_agent/persistence/{__init__.py,types.py,protocol.py}`. Create `apps/agent/tests/persistence/test_protocol.py`; Rust module tests live beside scanner/protocol.

**Interfaces:**
- Python immutable `Fingerprint(kind, sha256, mode, uid, gid, size_bytes)`; link-only optional fields are explicitly null.
- `ScopeSnapshot(scope_id, family, root_id, scan_id, boot_id, started_at, ended_at, started_monotonic_ns, ended_monotonic_ns, complete, failure_category, entries)`; entries map validated relative paths to fingerprints.
- Scope/root IDs: `systemd_system`, `cron_system_file`, `cron_system_directory`; family `systemd|cron`.
- `decode_snapshot(payload: bytes) -> tuple[ScopeSnapshot, ...]` validates one protocol-v1 response, including aggregate bounds and scan identity across scopes.
- `PersistenceProtocolError(ValueError)` is the shared Python rejection type.
- Rust `scan_fixed_scopes() -> SnapshotResponse`; test-only fixture-root injection must be unavailable in the production CLI/protocol.

- [ ] Write scanner tests with directory-descriptor fixtures: baseline contents, SHA-256, metadata, link hash without following its target, supported path patterns and unchanged fingerprint after mtime-only touch.
- [ ] Add tests for root/descendant swaps, file mutation, FIFO/device, permission failure, nonexistent versus empty roots, duplicate paths, exact-limit/limit+1, aggregate/read/depth/response bounds and safe path encodings. Each unsafe scan must return incomplete, never a fabricated empty complete scope.
- [ ] Write protocol tests: supported version decodes; unknown version/extra fields/traversal/hash/type/scan-time errors reject. Use no raw configuration in serialized responses.

```python
def test_unknown_protocol_version_is_rejected():
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(b'{"protocol_version":2}')
```
- [ ] Run `cargo test --manifest-path components/persistence-helper/Cargo.toml` and `cd apps/agent && uv run pytest tests/persistence/test_protocol.py -q`; confirm new tests fail before implementation.
- [ ] Implement descriptor-relative bounded reads, metadata-before/after checks and link-byte hashing; implement strict native/Python contracts with the exact bounds above.
- [ ] Repeat the focused tests and `cargo fmt --manifest-path components/persistence-helper/Cargo.toml --check`; require exit 0 before committing `feat: add bounded persistence snapshot scanner`.

## Task 2: Authenticated transport, consent installer and sandbox feasibility gate

**2026-10-19 amendment:** implement the accepted
[per-connection bootstrap boundary](../specs/2026-10-15-persistence-bootstrap-amendment-design.md).
Replace listener-only activation with actual-PID connected-stream validation and
use a templated Accept=yes service. Add `src/sources.rs`, `src/privileges.rs` and
`src/syscall_filter.rs` for source pinning/descriptor mounts, irreversible capability
reduction and scanner filtering. Their library/fixture checks are not Task 2
completion. Full-view/nested-mount/FD-closure/supervisor assembly is now tested in
rootless kernel fixtures with a guarded native entrypoint and absolute deadlines.
Consent installation and installed-service acceptance still precede Tasks 3–6. Do not change the
original evidence, retention, Incident or journal contracts.

**Files:** Create `components/persistence-helper/src/server.rs`, `components/persistence-helper/systemd/aegisx-persistence.{service,socket}`, `apps/agent/src/aegisx_agent/persistence/client.py`, `tools/launcher/src/aegisx_launcher/persistence.py`, `tools/launcher/src/aegisx_launcher/persistence_installer.py`, `tools/launcher/tests/test_persistence_installer.py`, `apps/agent/tests/persistence/test_client.py`, `scripts/test-persistence-helper.sh`. Modify `tools/launcher/src/aegisx_launcher/cli.py` and `components/persistence-helper/src/main.rs`.

**Interfaces:**
- `PersistenceClient(socket_path: Path).snapshot() -> tuple[ScopeSnapshot, ...]`; agent verifies helper peer UID 0. Fixed endpoint `/run/aegisx-persistence/collector.sock`.
- Native server accepts systemd socket activation only; root-owned policy selects authorized UID. Only `snapshot`/`status` requests, bounded framing and rate limits; no peer-provided paths.
- `PersistenceManager.check()/status()/enable(confirmed: bool, interactive: bool)/disable(confirmed: bool, interactive: bool) -> int`.
- Commands `aegisx persistence-check|persistence-status|persistence-enable|persistence-disable`; separate consent receipt `persistence-consent.json`. Defaults remain disabled.
- Installed binary `/usr/libexec/aegisx/aegisx-persistence-helper`; policy `/etc/aegisx/persistence-collector.json`, immutable to the agent UID.

- [ ] Write fake-command installer tests for explicit consent, unauthorized peers, unsafe artifact/paths/modes, hostile env, failed capability/sandbox proof, install/upgrade rollback and disable preservation of evidence/eBPF state.
- [ ] Write actual local-socket tests for peer credentials, wrong version, partial/oversized frames, duplicate request/scan identity, timeout/cancellation and one-client/rate-limit enforcement.
- [ ] Run focused pytest and native tests; verify failing cases before adding transport/installation.
- [ ] Implement fixed sanitized service startup and a minimal filesystem view, root-owned runtime dependencies and artifact validation. Enumerate dependencies without executing untrusted binaries as root. Socket directory remains root-owned/non-writable to clients; socket access is restricted to the authorized UID and checked again through peer credentials.
- [ ] Implement verified enable/upgrade/disable rollback and fixed allowlisted operations; never consume or store a supplied sudo password.
- [ ] On an explicitly authorized host, run the sandbox proof through `scripts/test-persistence-helper.sh /usr/libexec/aegisx/aegisx-persistence-helper`. Check actual UID/capabilities; reject home/shadow reads, mutations/link creation, namespace operations and outbound network. Confirm legitimate fixed-root scanning works and client mismatch fails.
- [ ] If a required constraint cannot be demonstrated, STOP and report before Tasks 3–6; no privilege downgrade. Otherwise rerun focused tests/lint and commit `feat: install isolated read-only persistence helper`.

## Task 3: Durable baseline and atomic journal admission

**Files:** Create `apps/agent/src/aegisx_agent/persistence/comparison.py` and `apps/agent/tests/persistence/test_store.py`. Modify `apps/agent/src/aegisx_agent/{local_store.py,local_types.py,local_policy.py,outbox.py,coverage.py}` and existing migration/cache/policy tests.

**Interfaces:**
- `diff_entries(previous: Mapping[str, Fingerprint], current: Mapping[str, Fingerprint]) -> tuple[ConfigChange, ...]`; `ConfigChange(path, operation, before, after)` with operation `added|changed|removed`.
- `PersistenceCommitResult(revision: int, event_ids: tuple[str, ...], baseline_only: bool)`.
- `LocalTelemetryStore.commit_persistence_snapshot(device_id: str, snapshot: ScopeSnapshot, expected_revision: int | None, cadence_seconds: int = 30) -> PersistenceCommitResult`.
- `LocalTelemetryStore.invalidate_persistence_scope(scope_id: str, category: CoverageGapCategory) -> None`; repeated degradation is idempotent and preserves prior entries.
- AsyncOutbox exposes both methods under its existing lock and cancellation-shielded worker adapter; legacy delivery-only mode rejects new persistence capture.
- SQLite tables `persistence_scopes` and `persistence_entries`, unique scope/path and explicit revision/eligibility/scan metadata; retained baseline size/status is separate from Event payload accounting.

- [ ] Write `test_initial_baseline_emits_zero_events`, `test_event_and_baseline_rollback_together`, `test_same_scan_retry_preserves_ids`, `test_unchanged_and_touch_only_emit_zero_events`, `test_two_writers_cannot_advance_same_revision`, and `test_external_write_invalidates_payload_usage_cache`.

```python
def test_initial_baseline_emits_zero_events(store, complete_snapshot):
    result = store.commit_persistence_snapshot("owned-test-device", complete_snapshot, None)
    assert result.baseline_only is True
    assert result.event_ids == ()
    assert store.count() == 0

def test_empty_complete_scopes_have_no_difference():
    assert diff_entries({}, {}) == ()
```
- [ ] Add add/change/remove, same-boot restart at 60 s versus >60 s, reboot, clock regression, independent scope degradation/rebaseline, storage quota, failed COMMIT, crash/reopen, migration v0/v2/v3 -> v4 and failed migration preservation tests.
- [ ] Run `cd apps/agent && uv run pytest tests/persistence/test_store.py tests/test_local_store.py tests/test_payload_usage_cache.py -q`; verify new atomicity tests fail before implementation.
- [ ] Implement comparison, additive v4 migration and one transaction for revision check, difference calculation, quota admission, Events and baseline advancement. Do not nest the existing public `enqueue()` transaction: extract a transaction-internal admission operation preserving the established cache/duplicate protection semantics. Failures roll back authoritative baseline/Event batch; record gap only after rollback/separately as appropriate.
- [ ] Register `PERSISTENCE_SCAN_INCOMPLETE`, `PERSISTENCE_HELPER_UNAVAILABLE`, `PERSISTENCE_PROTOCOL_ERROR`, `PERSISTENCE_SCAN_INTERRUPTED` as bounded coverage categories, component `persistence`, recovery mode `polling`. Add local policy v3 with SECURITY classification and unchanged 30-day retention.
- [ ] Run the focused tests, entire agent suite, Ruff and strict mypy; commit `feat: atomically journal persistence changes and baselines` only after all pass.

## Task 4: Typed backend Events, independent rules and PostgreSQL proof

**Files:** Modify `apps/api/src/aegisx_api/schemas/event.py`, `apps/api/src/aegisx_api/detection/defaults.py`, `apps/api/src/aegisx_api/maintenance/retention_policy.py`. Create `apps/api/src/aegisx_api/detection/rules/persistence.py`, `apps/api/tests/detection/test_persistence.py`, `apps/api/tests/integration/test_postgres_persistence.py`. Update coverage-gap and retention tests.

**Interfaces:**
- Pydantic `PersistenceConfigData` validates scope/family/root/path, before/after fingerprints, scan/boot IDs, both scan intervals and collector policy version. Three concrete Event classes join the existing discriminated event union; source fixed to `persistence_snapshot`.
- `PersistenceConfigAddedRule` ID `PERSISTENCE_CONFIG_ADDED`; `PersistenceConfigChangedRule` ID `PERSISTENCE_CONFIG_CHANGED`. Existing DetectionRule interface; severity `low`, contribution `5`.
- Server retention policy v3 adds exact source/type entries for 30 days. No PostgreSQL schema migration is needed because these remain Event payloads and existing Detection rows.

- [ ] Write matching/nonmatching/malformed/irrelevant/boundary and benign tests; assert low/5, source Event references, no removed rule, no running/enabled/malware claims and safely bounded reasons.

```python
def test_added_rule_is_low_context_not_a_high_risk_verdict():
    rule = PersistenceConfigAddedRule()
    assert rule.rule_id == "PERSISTENCE_CONFIG_ADDED"
    assert rule.severity == "low"
    assert rule.score_contribution == 5
```
- [ ] Write real PostgreSQL tests for all three typed Events, two expected Detections, source/evidence linkage, identical Event UUID retry, conflicting UUID payload handling, no Candidate/Incident promotion and retention protection. Use only the dedicated `aegisx_realtime_test` database.
- [ ] Run focused API tests; confirm new tests fail before implementation.
- [ ] Implement strict coherence/interval checks and pure registry rules, new gap categories and retention entries. Link reasons distinguish link observations from effective service state. Existing Event/Detection transaction and Incident semantics remain unchanged.
- [ ] Run API tests with `AEGISX_TEST_POSTGRES_URL` set to the dedicated database, Ruff/mypy and Alembic current/heads; commit `feat: detect evidence-backed persistence configuration changes`.

## Task 5: Agent coordinator and existing CLI/console integration

**Files:** Create `apps/agent/src/aegisx_agent/persistence/coordinator.py`, `apps/agent/tests/persistence/test_coordinator.py`. Modify `apps/agent/src/aegisx_agent/{config.py,service.py,cli.py,local_types.py}`, launcher persistence/status output and corresponding tests. Update `docs/agent.md`, `docs/event-model.md`, `docs/aegisx-cli-manual.md` with selective staging of our hunks.

**Interfaces:**
- `PersistenceCoordinator(client: PersistenceClient, outbox: AsyncOutbox, device_id: str, cadence_seconds: int = 30).capture_once() -> tuple[PersistenceCommitResult, ...]`.
- Settings `AEGISX_PERSISTENCE_MODE=off|auto|required`, default `off`; consent-aware enable sets `auto`. Environment override cannot silently broaden roots or bypass consent.
- One independent coordinator task; scans/SQLite calls do not block eBPF capture/ACK, HTTP delivery or the terminal loop. Shutdown owns and cancels its task/socket only, not the system service or other users' processes.

- [ ] Write coordinator tests for cadence/single-flight, initial baseline, independent scope failures, unavailable helper auto/required behavior, no consent, cancellation/restart and preserved realtime capture/delivery during a slow scan.
- [ ] Write CLI/status tests reporting actual readiness, declared coverage, completeness/last successful scan, baseline bytes and limitations; no raw configuration or secrets in logs/status.
- [ ] Run focused tests and confirm missing integration fails before implementation.
- [ ] Integrate atomic persistence admission separately from the existing polling `collect_events()` path; do not save baselines before shared batch enqueue. On unavailable/invalid evidence, record bounded degradation and rebaseline; required mode reports failure without deleting authoritative evidence.
- [ ] Verify existing Overview/Detection/Event drill-down displays new low signals and source evidence without a new UI or automatic Incident. Update event semantics, consent/disable commands and manual examples.
- [ ] Run agent and launcher full tests/Ruff/mypy; commit `feat: connect persistence capture to the existing operator workflow`.

## Task 6: Submission-ready demonstration and final acceptance

**Files:** Create `scripts/validate-persistence-safely.py`, `docs/persistence-evidence.md`, `docs/thesis-demo.md`, `docs/validation/2026-10-09-persistence-evidence.md` (execution date may update filename). Modify `docs/{implementation-map.md,progress.md,detection-backlog.md}` and manual demo links.

**Interfaces:** Safe validation defaults to isolated fixtures; an explicit real-host flag must explain exact uniquely named systemd fixture paths before any sudo operation. No enable/start or cron scheduling. Write private JSON acceptance report with fixture Event IDs, checksum/ACK/backend equality, rule scores and cleanup outcome.

- [ ] Write harness tests proving no overwrite, exact owned-path cleanup, cleanup on timeout/interrupt, safe path rendering, no cron job/service execution and no secrets in artifacts.
- [ ] Implement the harness and thesis guide: run/install prerequisites, truthful process exec demo, persistence add/change/remove demo, benign comparison, Event/Detection inspection, architecture diagram, polling/coverage limits and troubleshooting. Clearly distinguish telemetry capture, contextual Detection and confirmed threat.
- [ ] Run safe fixture validation first. Only after explicit host-install consent, prove actual sandbox behavior and a harmless owned systemd fixture end-to-end. A failed host proof is an incomplete milestone, not a successful synthetic demonstration.
- [ ] Run all API/PostgreSQL, agent and isolated-state launcher tests; Python Ruff check/format and strict mypy; both native projects' test/fmt/clippy; unchanged eBPF helper acceptance as required by spec; Alembic current/heads and migration tests; Docker/Podman Compose config and foundation checks.
- [ ] Check staged whitespace and exact status. Report unrelated pre-existing whitespace separately; never silently fix/stage it. Verify no evidence reset/prune, no production Incident policy and no response execution were added.
- [ ] Record exact counts, commands, host report paths, known misses and failure categories. Commit documentation/validation separately; do not claim broad malware coverage or estimate completion percentages from test counts.

## Execution and handoff

Each task uses red/green verification and a logical commit. Do not install privileges
without separate end-user consent. Stop on any required weakening of sandbox,
transport authentication, atomic journal persistence or Incident semantics.

Recommended execution: Native for a sequential, shared-interface implementation,
then an independent whole-branch review before handoff. Subagent-driven is an
alternative if the user prioritizes independent task reviews over context cost.
Written-plan review and execution-method selection precede product implementation.

Submission-ready means the documented Linux monitoring/detection slice runs,
evidence can be inspected, safe/benign demos pass and limitations are explicit.
It does not mean a production antivirus/EDR, universal persistence coverage or
automatic prevention. Later Incident promotion/Policy/blocking need separate specs.
