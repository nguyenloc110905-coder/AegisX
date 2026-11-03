# Exec File Provenance Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans for the preserved native/inline method. Implement task-by-task with TDD and obtain one fresh whole-branch review before integration. Steps use checkbox syntax. Do not dispatch independent implementers or activate the daily-host helper.

**Goal:** Preserve bounded kernel file-object observations on exec without inventing file trust, losing lifecycle evidence, or changing rules.

**Architecture:** API-first strict nested Event JSON contract, then an optional enriched lifecycle BPF object selected before attach. AGXR3 transports metadata on the existing exec record, with independent opt-in, hash-bound consent and explicit coverage; AGXR1/2 stay unchanged.

**Tech Stack:** Existing FastAPI/Pydantic/SQLAlchemy/PostgreSQL, Python agent/SQLite journal, Rust/libbpf CO-RE helper, stdlib launcher and owned QEMU/KVM VMs.

**Spec:** `docs/superpowers/specs/2026-10-28-exec-file-provenance-foundation-design.md` (approved in chat).

**Status:** Tasks1..6 verified on the feature branch by2026-11-03. Actual CLI/
sudo/PAM installation passed after explicit user approval of a separate VM-only
administrator fixture; that temporary privilege was revoked after testing.
See `docs/validation/2026-11-03-provenance-installer-acceptance.md`. No daily-host
activation or automatic main/remote integration is authorized by verification.
Task2 prototype reached a failed native design gate on2026-10-29. User delegated
the preferred repair: spec revision R2 separates kernel context from fstat identity;
the amendment below supersedes the R1 device-equality oracle. Native revalidation
is required before calling Task2 complete. Historical failure report is retained.

### R2 repair amendment (before resuming Task2)

- [x] Add failing API tests for strict metadata v2 `identity_scope=kernel_inode_superblock`
  (all states) and available-only unsigned64 `filesystem_magic`. Preserve every
  v1 test and reject adding v2 fields to v1, even null. JSON must round-trip without
  fabricated scalars. Add real PostgreSQL v2 read-back and first-write-wins tests.
- [x] Implement API compatibility in `schemas/provenance.py`; no Event schema
  change, migration, backfill or detection change. Native emits v2 only; API keeps
  v1 as historical unspecified-scope evidence, never auto-upgraded.
- [x] Write failing Rust v2 ABI tests: version2, magic offset360..368 absolute,
  reserved368..384 zero; unknown/unavailable magic zero; enriched-v1 rejected;
  legacy320 unchanged. Add `filesystem_magic:Option<u64>` and fixed identity scope
  to new metadata. Check s_magic alongside other scalars before publishing.
- [x] Replace the invalid native oracle explicitly: pre-exec held FD -> fdinfo
  mount ID -> unique mountinfo device for controlled Btrfs/ext4 fixtures, fstatfs
  magic, and retained fstat inode/type/links. Test parser missing/ambiguous/malformed
  entries with literals; fail rather than fallback. Record userspace fstat device
  separately, including expected Btrfs mismatch; assert all captured fields and
  script vs interpreter / legacy filename. No per-filesystem assertion skip.
- [x] Prove the corrected gate on owned Fedora/Btrfs and Ubuntu/ext4 guests with
  identical test bytes, exact caps, no host changes, then full API/Rust/static checks.
  Preserve failed R1 logs and report that fstat identity is NOT implemented.
- [x] Commit spec/plan adjustment separately from repair code. Resume Task2..6
  using R2 metadata across API, native, AGXR3, agent, consent and CLI interfaces.

## Global Constraints

- Existing `process.exec_observed`, `process_ebpf`, executable path, UUID inputs, process identity, durable-before-ACK, first-write-wins and SECURITY retention remain unchanged.
- New captured `exec_file_provenance` is version2 with identity_scope `kernel_inode_superblock`, capture method `sched_process_exec_bprm_file`, scope `final_bprm_file`. Legacy v1 ingestion stays unchanged; absence is legacy/off, never numeric zero or available metadata.
- Available requires every scalar; unknown/unavailable forbid scalars. No boolean-as-integer coercion, arbitrary keys or raw telemetry logging.
- Legacy ABI remains 320 bytes; enriched ABI is 384 bytes with the spec's 64-byte extension. Select one lifecycle hook set before attach.
- Provenance defaults off. Exact capability ceiling CAP_BPF,CAP_PERFMON; no root Python, new privileges, content reads, arguments, environment, security-disable workaround or daily-host activation.
- No new Event/Detection/rules, score changes, allowlisting, Incident/Decision/Response semantics, AI, UI, notifications, hashes or historical backfill.
- Server-first deployment needs an exact metadata read-back; consent/native readiness is not backend compatibility.
- Preserve the four unrelated dirty main paths. Execute in a dedicated `feature/exec-file-provenance` worktree, not an existing unrelated feature branch.
- No new tables/migration expected; Alembic head remains `0008_realtime_check_names`.

## Review Focus

1. Old API silently discards provenance despite HTTP success: pin exact stored JSON and u64 preservation (Task 1).
2. Successful script exec identifies the interpreter, or an FD pathname misleads the analyst: retain explicit scope and fstat ground truth (Tasks 2/6).
3. Fallback/partial attach creates duplicate hooks or mixed record lengths: select before attach and close all partial resources on fatal attach failure (Task 2).
4. Cross-feature enable/reinstall renews unrelated consent or leaves a half-installed helper: independent receipts, exact-byte rollback, explicit stale status (Task 4).
5. Load/loss, restart or journal failure makes healthy lifecycle look like complete provenance: checked counters, unknown records, stable UUID and durable ACK ordering (Tasks 3/6).

## Fixed wire and validation decisions (builder choices within approved spec)

The 384-byte extension uses native-endian integers at the spec offsets. Version=2
on EXEC. State codes: 1=available, 2=unknown, 3=unavailable; reasons 0=none,
1=read_failure, 2=missing_file, 3=feature_unavailable. Invalid combinations fail
closed. R2 places u64 filesystem_magic at extension offset40 and reserves48..63.
Non-available scalars and all reserved bytes are zero on the native wire
and absent from the JSON object. FORK/EXIT have an entirely zero extension.
`file_type` accepts only POSIX file-type tags (0x1000,0x2000,0x4000,0x6000,
0x8000,0xa000,0xc000), never permission bits. Inode is u64; link count is u32;
device major/minor are 12/20-bit unsigned; filesystem magic is u64. Zero inode is
not fabricated as unknown. R2 values are kernel context, never portable fstat identity.

Protocol choice: provenance off + credentials off => v1; provenance off +
credentials on => v2; provenance requested => v3 whether enriched capture works
or not. Header/message IDs/bounds/control ordering remain unchanged.

v3 EXEC adds `exec_file_provenance`. v3 FORK/EXIT do not carry this JSON field.
HELLO adds `provenance={requested:true,state:active|unavailable,
capture_mode:enriched|legacy,reason:null|unsupported|permission_denied|start_failure}`.
Active requires enriched and null reason; unavailable requires legacy and a
reason. HEALTH adds that status plus u64 `attempted`, `available`, `unknown`.
These count enriched EXEC records consumed/decoded by the helper, not all kernel
exec attempts or backend-delivered Events. Attempted=available+unknown; legacy
fallback has zero metadata counters. Metadata read failures increment unknown,
not a false successful capture or a new loss count. Existing ring loss counters
describe records not consumed. No independent provenance sequence or ring.
v3 `credentials` is the unchanged v2 status object if requested, otherwise null.
No v3 downgrade, coercion or mixed-version packets after session start.

New Python type names: `ExecFileProvenanceData` in API schema module;
`ExecFileProvenance`, `ProvenanceStartupStatus`, `ProvenanceCoverageStatus` in
agent `realtime/provenance.py`. Frozen strict agent objects mirror the JSON
contract. New Rust module `provenance.rs` owns the typed metadata/ABI extension;
both languages share checked golden JSON/frame fixtures, not source imports.

### Task 1: API persistence contract (first independently testable slice)

**Files:** create `apps/api/src/aegisx_api/schemas/provenance.py`,
`apps/api/tests/test_exec_provenance.py`,
`apps/api/tests/integration/test_postgres_provenance.py`; modify
`apps/api/src/aegisx_api/schemas/event.py`. Keep ingestion services/rules unchanged.

**Interfaces:** `ExecFileProvenanceData` is a strict, frozen Pydantic model with
the spec fields, discriminated through after-validation. Add nullable/default
None `ProcessExecObservedData.exec_file_provenance`; explicit null is treated as
legacy absence. Envelope validation requires source `process_ebpf` when present;
the reserved field on any non-exec Event data is rejected, not silently discarded.
Preserve existing exec identity requirements and all legacy payload behavior.

- [x] Write failing tests `test_available_round_trip_preserves_u64_inode`,
  `test_unavailable_states_have_no_file_scalars`,
  `test_reject_invalid_provenance_contract`,
  `test_provenance_requires_exec_source_and_identity`,
  `test_non_exec_event_rejects_provenance`, and
  `test_legacy_exec_remains_valid`. Assert all states/reasons, absent/null,
  boolean version/scalars, extra keys, permission bits, bounds, and missing fields.
- [x] Run `uv run --project apps/api pytest apps/api/tests/test_exec_provenance.py -q`;
  expect RED because metadata is currently discarded / no strict model exists.
- [x] Implement the model and envelope boundary checks; do not forbid unrelated
  historical extra keys globally. Validate only this reserved evidence field.
- [x] Add SQLite ASGI ingestion read-back and dedicated PostgreSQL tests: exact
  nested JSON with inode `2**64-1`, available/unknown/unavailable/legacy, repeated
  UUID with changed valid metadata retains first payload and Detection count;
  malformed metadata rejects ingestion without persisting a partial batch.
- [x] Run focused tests on SQLite and a dedicated PostgreSQL database via
  `AEGISX_TEST_POSTGRES_URL`, then API Ruff/format and strict mypy; require real
  PostgreSQL PASS, not an integration skip. No development database writes.
- [x] Update `docs/progress.md` with verified scope; commit `feat: preserve strict exec file provenance evidence`.

### Task 2: Optional native capture and ABI feasibility gate

**Files:** create helper `bpf/process_exec_provenance.bpf.c`,
`bpf/process_exec_provenance.h`, `src/provenance.rs`,
`tests/provenance.rs`, `tests/provenance_native.rs`; modify helper `build.rs`,
`src/{lib,probe,bpf}.rs`. The opt-in native test executable is VM-only and must
be clearly distinguished from acceptance of the actual shipped helper in Task6.

**Interfaces:** Rust `ExecFileProvenance` represents the validated JSON fields;
`decode_provenance_record(bytes:&[u8])->Result<ObservedLifecycleRecord,InvalidRecord>`
validates the 384-byte record. The wrapper holds unchanged `BpfLifecycleRecord`
plus optional metadata; the legacy repr(C) stays320bytes. Use `consume_observed`
for enriched records; legacy `consume` refuses to silently discard enrichment.
`ProcessCollector::load_with_provenance(ring_size:u64,requested:bool)` returns
the single collector plus startup status; existing `load_and_attach` stays legacy.

- [x] Write failing ABI tests for exact offsets/length/enums/reserved, zero
  FORK/EXIT extension, u64 inode, read_failure/missing_file states and malformed
  combinations; verify all legacy 320-byte decoder tests remain unchanged.
- [x] Run `make helper-test`; confirm RED for missing contracts, not toolchain absence.
- [x] Implement checked bprm file/inode/superblock reads in a separate object;
  retain failed metadata as unknown. Read inode mode's type bits only. No pathname
  resolution. Preserve lifecycle counter/ring configuration and hook semantics.
- [x] Separate open/load selection from attachment: enriched load failure selects
  legacy before any attachment. Attach failure is fatal after releasing partial
  links; do not retry another object after attaching hooks. Test no duplicate set.
- [x] Run ABI tests, BPF build, fmt/clippy and simulated unsupported/read-failure
  tests. Add a bounded native fixture runner with retained-FD fstat ground truth
  for ordinary ELF and shebang interpreter on an owned VM before proceeding to
  installer work. If final-file semantics or exact caps fail, stop and report.
- [x] Update progress with native proof versus unverified support; commit `feat: capture optional exec file metadata in lifecycle records`.

### Task 3: AGXR3 and durable agent delivery

**Files:** create agent `realtime/provenance.py`, helper `protocol/golden-v3.json`,
agent tests `realtime/test_provenance{,_protocol,_source,_journal}.py`; modify
helper `src/{main,protocol,session,security}.rs`,
agent `realtime/{types,protocol,normalization,source,coordinator}.py`,
`config.py`, `runner.py`, `runtime_status.py` and related existing tests.

**Interfaces:** `KernelLifecycleRecord.exec_file_provenance` defaults None;
`RealtimeProcessSource(...,provenance_requested:bool=False)` expects the fixed
version matrix above. HELLO/HEALTH and coordinator status expose optional typed
provenance status. Runtime heartbeat schema=3 only when provenance is present;
retain schema1/2 meaning. Preserve `kernel_event_uuid` signature and algorithm.

- [x] Add failing cross-language golden tests: exact v1/v2 bytes, v3 with/without
  credentials, invalid/null combinations, mixed versions, malformed native data
  and v3 control packets. Preserve 12-byte header and 16KiB payload bound.
- [x] Run Rust and agent focused tests; verify RED for v3/new typed fields.
- [x] Implement typed serialization/validation and explicitly allowlisted
  `AEGISX_EBPF_EXEC_PROVENANCE=1` (absence off, any other supplied value rejected).
  No v3 field on legacy frames. Unknown metadata cannot prevent valid normalization.
- [x] Add failing source/coordinator/journal tests: repeated exec/PID reuse UUIDs,
  same UUID with/without metadata, first-journal-payload wins, offline replay,
  failed journal write no ACK, mixed credential/exec global sequence, 10000 shared
  pending limit, read failures and counter monotonicity. Keep reconciliation
  membership/HEALTH fence unchanged. Pin omitted legacy metadata, not a null field.
- [x] Implement delivery/status and validate exact nested JSON through Task1 API;
  run full agent and Rust suites, Ruff, mypy, fmt/clippy. Commit `feat: transport exec provenance through opt-in AGXR3` after progress update.

### Task 4: Explicit opt-in and transactional installer

**Files:** create launcher `provenance.py`, agent test
`realtime/test_provenance_consent.py`, launcher
`tests/test_provenance{,_install}.py`, `scripts/test-provenance-support.py`;
modify agent `realtime/install_state.py`, launcher
`{cli,installer,service_worker}.py`, `.env.example`, packaging manifest as required.

**Interfaces:** `ProvenanceManager` mirrors credential manager's
`check/status/enable(confirmed:bool,interactive:bool)/disable(...)` methods.
`resolve_provenance_capture(settings)->bool` validates independent feature
receipt and helper hash. Add layout `provenance_receipt` named
`exec-provenance-consent.json` and `provenance_proof`; installer accepts explicit
`provenance_consent:bool=False`, never infers consent from a prior receipt.

- [x] Write failing tests for all four feature combinations, absent/stale/unsafe
  receipts, path/hash/cap mismatch, invalid env override, read-only check/status,
  noninteractive explicit confirmation and stop/lock preconditions.
- [x] Run focused agent/launcher tests and verify RED.
- [x] Implement narrowly scoped root-owned hash-bound receipt, config and commands;
  run harmless native proof as invoking user with the installed exact-cap helper,
  compare retained-FD fstat, require available metadata. No user namespace or
  host-root transition is needed for this proof. Readiness is not backend proof.
- [x] Inject failure at proof/config/binary/each receipt/fsync/rename/restart
  boundaries. Assert exact old bytes/modes restored and no unrelated consent
  renewed; upgrading a helper can invalidate, never silently re-consent, the other
  feature. Preserve unavailable diagnostics when rollback itself fails.
- [x] Run launcher/agent suites and static checks; update CLI manual on the
  feature branch without overwriting main's unrelated manual edit. Commit `feat: require independent consent for exec provenance`.

Task4 scope note: no automatic service restart was introduced; stop/lock/install/
prove/manual-start preserves existing behavior. Native proof passed both guests;
real root-owned receipt consumption passed Fedora. Full CLI→sudo/PAM installation
is a separate unverified release gate because the lab account has no existing
sudo authorization. No sudoers/group/security workaround is permitted merely to
pass that gate. See the Task4 validation report and ledger rulings.

### Task 5: Read-only inspection and operational documentation

**Files:** modify API `operator/{types,repository}.py`, focused
`tests/operator/test_repository.py`, `tests/operator/test_cli.py`,
`docs/{event-model,agent,implementation-map,progress,aegisx-cli-manual}.md`.

**Interfaces:** append optional `EventRow.exec_file_provenance` containing only
the validated bounded metadata object. Existing `show event ID --json` exposes
that field; no new summary grouping or arbitrary Event.data dump.

- [x] Write failing CLI/read-back tests: maximum u64 exact JSON, legacy absence,
  unknown vs unavailable, invalid old stored object rendered as unknown/omitted
  rather than trusted scalars, and no args/environment/content/raw paths added.
- [x] Run focused operator tests, verify RED, then implement typed projection
  without SQLite scalar integer coercion; preserve pagination and existing fields.
- [x] Document server-first sequence, separate consent/native/live/backend states,
  interpreter limitation, command usage and disable/rollback; run operator and
  launcher tests plus static checks. Commit `feat: expose bounded exec provenance in CLI evidence`.

### Task 6: Owned-VM acceptance, full verification and handoff

**Files:** create `scripts/validate-exec-provenance-safely.py`,
`docs/validation/2026-10-28-exec-file-provenance.md`; modify focused native tests
and progress/map with exact evidence. Reuse owned-VM authorization checks.

- [x] Add red/green validator tests that reject wrong VM identity, root Python,
  unbounded workload, wrong caps, missing proof, incomplete pipeline and stale
  output. Do not download malware or execute privilege-escalation exploits.
- [x] In separately authorized Fedora and Ubuntu guests test ELF, repeated exec,
  FD/execveat, unlinked FD, shebang/explicit interpreter, fast exit, PID reuse,
  symlink/hardlink and failed exec. Record expected fstat object and actual event.
  Empty filename remains an explicitly reported legacy limitation, not fake data.
- [x] Test fallback with credentials off/on, partial reads, bounded saturation /
  ring loss, journal/retry, restart and per-record uncertainty. Compare the same
  build with provenance off/on; report measured overhead and loss, not universal
  malware coverage or throughput claims. Isolate artifacts and stop guests afterward.
- [x] Use dedicated PostgreSQL17 database(s), never development evidence, and run
  all API, agent, launcher and helper tests. Confirm no unexpected skips except
  declared native opt-in cases separately proven by recorded native runs.
- [x] Run `make api-lint api-type agent-lint agent-type launcher-lint launcher-type
  helper-lint`; run Ruff format checks for all three Python trees. Run Alembic
  upgrade/current/heads/check and downgrade/upgrade on a separate disposable
  migration database, plus Compose config validation with available provider.
- [x] Run foundation and scoped git whitespace/status checks; distinguish main's
  pre-existing dirty whitespace from branch regressions. Inspect final diff for
  unchanged rules, scores, Incident semantics, capability ceiling and no host activation.
- [x] Obtain fresh whole-branch review, fix material findings and rerun affected
  checks. Commit acceptance report only with observed results. Merge/push only
  after verification and report the actual remote SHA, remaining limits, exact
  user commands and that the daily-host helper was not silently activated.

Integration is deliberately not performed by these verification checkboxes:
the branch is ready for the user's merge/PR/keep decision; no remote SHA is
claimed because nothing was pushed. Native/report opt-in skips and the older
credential pack's private-report skip are explicitly documented, not counted as
freshly executed privileged tests of that separate pack.

## Handoff and completion rule

No checkbox is complete until its evidence exists. No whole-foundation claim
before Task6 passes. A verified API slice is useful but not live kernel provenance.
Execution preserves the established native/inline method and safety gates; a
material spec/security deviation requires a stop and report rather than a guess.
