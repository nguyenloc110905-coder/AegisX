# Credential-change Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Preserve the current native/inline method, with one fresh whole-branch reviewer; do not dispatch independent implementers without a new user choice. Steps use checkbox syntax.

**Goal:** Prove a bounded set of successful task credential changes, persist explainable evidence and one low-risk context rule without harming existing lifecycle capture.

**Architecture:** Separate optional credential BPF object/ring; strict AGXR2 opt-in with AGXR1 byte compatibility. A matched entry/return record is durable before ACK, feeds the existing Event/Detection pipeline, and never modifies process-membership reconciliation. Consent and coverage are explicit per component.

**Tech Stack:** Existing Rust/libbpf CO-RE helper, C BPF, Python agent/FastAPI/Pydantic/SQLAlchemy, SQLite journal, PostgreSQL17, stdlib launcher/systemd CLI.

**Spec:** `docs/superpowers/specs/2026-10-27-credential-change-foundation-design.md` (approved in chat).

## Global Constraints

- `process.credentials_changed`, source=`process_ebpf_credentials`, subject_scope=`task`; track exactly the eight UID/GID scalars plus namespace inode/level, not complete security credentials.
- IDs positive signed32; credential scalar IDs u32; namespace level0..2^31-1; kernel times0..2^63-1 and both starts≤entry≤return. Unknown is never numeric0.
- Separate bounded credential ring and pending hash max8192; lifecycle ABI320bytes unchanged.
- Ordinary-user Python; exact existing CAP_BPF,CAP_PERFMON ceiling; no CAP_SYS_ADMIN/root app/sudo passwords/security-disable fallback.
- Credential capture defaults off, requires explicit consent bound to the installed helper hash; no daily-host helper replacement as a test side effect.
- One `EFFECTIVE_UID_ZERO_TRANSITION` rule, low/10, exact spec predicate; no automatic Incident, response, allowlist, attack attribution or new aggregate score.
- No new tables expected. Local SECURITY/server30day policy entries must be versioned; existing evidence protections retained.
- Preserve main's four unrelated dirty paths and every unrelated Persistence worktree. Base3e665f5; use a dedicated implementation branch/worktree, not the background-service branch.
- Actual credential-gain fixtures run only in an identified disposable authorized VM. If none is available, Task1 native acceptance is blocked; report this and do not substitute daily-host sudo/exploit tests.
- Do not claim multi-distro support until a second distro/kernel is verified. No reboot/logout test or automatic activation/merge into the running host.

## Review Focus

1. A non-leader thread changes credentials while its group leader exits or exec de-threads: never attach evidence to another incarnation (Tasks1/2 tests).
2. New credential hook is unavailable or fails after startup: lifecycle remains usable and CLI distinguishes coverage (Tasks1/2/4 tests).
3. Mixed-stream ACK passes a not-yet-durable credential record, or credential flood changes lifecycle watermarks: forbid both (Tasks1/2 tests).
4. Helper upgrade/proof/receipt write partially fails: previous binary/receipts/config remain usable and opted-out users remain off (Task4 tests).
5. Benign sudo, namespace root and repeated glibc per-thread transitions are mislabeled as malicious or accumulate into automatic response: preserve task facts/low rule and no promotion (Tasks3/5 tests).

## Wire and internal interfaces fixed before product code

Frame remains magicAGXR,12byte `!4sHHI`, canonical sorted compact UTF8 JSON object,
max16KiB. Credential-off emits version1 exactly; requested credential sessions emit
version2 even when unsupported so lack of support is visible. No mixed frame versions
inside a session; controls echo that session's version. Message IDs1..7,100,101 retain
meaning; new `CREDENTIAL_CHANGE=8`. HELLO remains unsequenced; all later outgoing
messages use one session-wide monotonic sequence. Global unacknowledged data bound
10000 covers lifecycle AND credential data; control messages cannot bypass pending data.

V2 payload changes (all existing bounds/strict unknown-field rejection retained):

- HELLO: existing fields, protocol_version2, existing three lifecycle hooks, plus
  `credentials={requested:true,state:active|unavailable,reason:null|unsupported|permission_denied|start_failure}`.
- CREDENTIAL_CHANGE: session_id/sequence/boot_id; tgid/tid; process_start_time_ns,
  task_start_time_ns; kernel_entry_time_ns/kernel_event_time_ns; before/after exact
  ten-field snapshots; observed_fields_version1, subject_scope task,
  capture_method commit_creds_fexit. No arbitrary comm/path/argv extension.
- HEALTH: existing fields remain lifecycle-only, including produced/consumed/lost
  and last_lifecycle_sequence. Add credentials object with state active|unavailable|failed,
  same startup reasons plus capture_failure|record_loss; produced/consumed/lost,
  last_credential_sequence, ring_size, capture_errors. `capture_errors` counts failure
  observations, not a claimed exact number of missed changed-credential Events.
- CREDENTIAL_CHANGE is emitted only if credential state is active; unavailable/failed
  sessions still carry healthy lifecycle data. Transport/protocol corruption remains
  a whole-source failure; do not pretend that corrupted bytes are module-only.

Counter semantics: produced increments on successful ring submission per component;
consumed increments after that component's ring record is consumed by helper, not
after backend delivery. Agent must process each lifecycle record durably before
receiving the next HEALTH reconciliation fence, as today. Credential records never
increment lifecycle counts or touch `RealtimeSnapshotReconciler`. ACK may advance
through control/HEALTH only after every prior data record was durable. Loss closes
the component's trust interval; unknown capture loss yields dropped_event_count=null.

New bounded gap categories: CREDENTIAL_UNSUPPORTED, CREDENTIAL_PERMISSION_DENIED,
CREDENTIAL_START_FAILURE, CREDENTIAL_CAPTURE_FAILURE, CREDENTIAL_RECORD_LOSS;
component=`realtime_credentials`, recovery_mode unavailable or realtime, NEVER polling.
Existing gap categories/semantics remain valid. No lifecycle polling claim for credentials.

Credential ring defaults1MiB with no new tuning input in this slice; existing
lifecycle ring bounds/default remain unchanged. Pending hash8192 is fixed. In an
active session, first observed credential loss changes that component to failed
until a controlled helper restart; record its unavailable interval, do not resume
silently on the next HEALTH. Per-component work is bounded even under sustained load.

Native credential ABI proposed128bytes, asserted in C and Rust: u64 entry_ns,
return_ns,leader_start_ns,task_start_ns; u32 kind(4),tgid,tid,reserved(0); two snapshots
of10u32 in the spec's order. Explicit offsets/endianness fixtures, no pointer/padding
leak. Pending key `(tgid:u32,tid:u32,task_start_ns:u64)` plus entry's leader identity.
Capture all eligible positive-ID tasks at entry, including unchanged candidates;
compare tracked scalars at return. Thus no-op does not require an ambiguous skipped
entry marker. Detect occupied pending keys rather than overwriting them. Attach exit
before entry; readiness only after both hooks; unmatched startup/teardown calls are
conservative unavailable intervals. Never silently infer equality after read failure.

### Task 1: Native optional collector and compatibility proof (hard feasibility gate)

**Files:** create `components/ebpf-helper/bpf/credential_changes.bpf.c`,
`bpf/credential_changes.h`, `src/credentials.rs`, `tests/credentials.rs`,
`protocol/golden-v2.json`, `scripts/test-credential-helper.sh`; modify helper
`build.rs`, `src/{lib,bpf,probe,main,protocol,session,security}.rs` and existing tests.

**Interfaces:** `CredentialSnapshot`/`BpfCredentialRecord` in `credentials.rs`;
`CredentialCollector::load_and_attach(ring_bytes:u64)->Result<Self,CollectorError>`,
`consume(maximum:usize)->Result<Vec<BpfCredentialRecord>,CollectorError>`,
`counters()->Result<CredentialCounters,CollectorError>`; `Session::record_credential()`
returns global sequence without changing last_lifecycle_sequence. Add helper env
`AEGISX_EBPF_CREDENTIALS=1` (absent=off; any other supplied value rejected). No other
new environment input. Helper never executes external commands.

- [x] Write failing Rust tests `credential_record_abi_is_128_bytes`,
  `v1_vectors_remain_byte_identical`, `v2_vectors_roundtrip_strictly`,
  `credential_sequence_does_not_change_lifecycle_counters`,
  `ack_bound_covers_both_data_kinds`, `unsupported_credentials_preserve_lifecycle`;
  assert8message kind, complete snapshots, independent3→3 lifecycle count after a
  credential record, and no ACK beyond sent/session mismatch accepted.
- [x] Run `cargo test --manifest-path components/ebpf-helper/Cargo.toml` and verify
  RED for missing new contracts, not missing compiler dependencies. Record required
  AEGISX_CLANG/AEGISX_BPFTOOL paths; do not install a toolchain without disclosure.
- [x] Implement the separate BPF object, matched scalar capture, read-error checks,
  task-exit cleanup and bounded error counters; use only current-task credentials
  at return. Keep lifecycle object/maps untouched and effective capability drop
  after initialization. Round-robin bounded consumption prevents credential flood
  starving lifecycle delivery; max64 records/component per send turn.
- [x] Add native script assertions for no-op/denied suppression, UID drop/regain,
  non-leader change, namespace-root distinction, pending overflow/reentry/read-fault
  injection, teardown, exec de-threading and loss visibility. Real gain/drop fixtures
  are fixed C binaries inside the VM, not privileged Python or host SUID artifacts.
  Emit private JSON with exact Event candidates, kernel, verifier result, measured
  resources and capability proof; no pointers or unredacted environments.
- [x] In an explicitly identified disposable VM, stage the candidate only at the
  existing fixed installer path under normal ownership/capability checks. Use the
  unchanged v1 installer baseline proof, then a private AF_UNIX parent running
  `test-credential-helper.sh` against that VM's installed candidate in v2. This probe
  must not use the old live agent, production database or daily-host helper.
  Expected: direct before/after capture with only the two approved file caps and
  effective caps dropped after attach. If unsupported, permission exceeds ceiling
  or no authorized VM exists: record native acceptance NOT VERIFIED and STOP before
  Task2. Do not claim synthetic tests satisfy this gate.
- [x] Run Rust tests/fmt/clippy, old helper proof and new VM proof. Commit only Task1
  paths: `feat(helper): capture bounded optional credential transitions`. Deliver
  the standalone native proof as the first testable slice, not a deployed feature.

### Task 2: Agent typed protocol, durable journal and independent coverage

**Files:** create `apps/agent/src/aegisx_agent/realtime/credentials.py`,
`tests/realtime/test_credentials.py`; modify `realtime/{protocol,source,coordinator}.py`,
`config.py`, `runtime_status.py`, `local_types.py`/coverage code and existing realtime,
runtime/offline pipeline tests. Keep existing `KernelLifecycleRecord` leader-only.

**Interfaces:** frozen `CredentialChangeRecord` and `CredentialCoverageStatus`;
`normalize_credential_record(external_device_id:str,record:CredentialChangeRecord,
anchor:ClockAnchor)->NormalizedEvent`; deterministic UUID algorithm in the spec.
`RealtimeProcessSource.launch(..., credentials:bool=False)` passes only the new
validated env opt-in. New agent setting `AEGISX_CREDENTIAL_TELEMETRY=false` requires
the matching feature-consent receipt (Task4) before passing true.

- [ ] Add RED tests `credential_event_uuid_is_replay_stable_and_task_scoped`,
  `nonleader_credential_event_does_not_create_process`, `interleaved_ack_waits_for_durable_store`,
  `credential_loss_leaves_lifecycle_healthy`, `v1_agent_behavior_is_unchanged`,
  `missing_receipt_never_enables_capture`; use golden-v2 from Task1. Assert no-op,
  booleans/overflows, missing namespace, inverted time and unknown fields rejected.
- [ ] Run `uv run --project apps/agent pytest apps/agent/tests/realtime -q`; verify
  feature assertions fail before changes. Implement separate parsing/routing rather
  than coercing the new record into existing leader lifecycle types.
- [ ] Journal exact canonical Event before ACK using existing async outbox boundary.
  Keep pending data on SQLite write failure; no HEALTH ACK can skip it. Add restart,
  replay, offline retry/quarantine and process/TID reuse tests. Credential gaps use
  the fixed categories above, with unavailable startup reason visible; no polling
  recovery fiction and no stale pending state across helper sessions.
- [ ] Publish runtime schema2 with `credentials` status/counters alongside unchanged
  lifecycle fields; old advisory schema1 still parses in downstream readers as
  credential status unknown, not active. Test heartbeat failure cannot lose evidence.
- [ ] Run agent suite, Ruff and strict mypy; native mixed-stream fixture confirms
  lifecycle reconciling watermark is unchanged under credential load. Commit
  `feat(agent): journal credential evidence with separate coverage`.

### Task 3: API contract, one pure rule, retention and readable evidence

**Files:** create `apps/api/src/aegisx_api/detection/rules/credentials.py`,
`tests/detection/test_credentials.py`, `tests/integration/test_postgres_credentials.py`;
modify schemas/event.py, detection registry, ingestion mapping if necessary,
maintenance/retention_policy.py, operator/{types,repository,cli,runtime}.py;
modify agent local_policy.py and tests for its new event priority/version.

**Interfaces:** `ProcessCredentialsChangedData`/`ProcessCredentialsChangedEvent`
with strict typed before/after; `EffectiveUidZeroTransitionRule.evaluate(Event)->RuleMatch|None`.
Rule ID/severity/score exactly EFFECTIVE_UID_ZERO_TRANSITION/low/10. No new table.

- [ ] RED tests `effective_uid_zero_transition_matches_exact_source_event`,
  `legitimate_transition_remains_low`, `namespace_root_does_not_match`,
  `drop_or_real_uid_only_change_does_not_match`, `malformed_direct_model_fails_closed`;
  assert source Event reference, initial namespace both sides/equal inode, euid1000→0,
  low/10 and neutral reason including TID/TGID. No tool-name authorization guessing.
- [ ] Implement schema/rule/registry and Event process identity projection, bounded
  source-specific operator detail `credential_change` containing exactly task IDs,
  capture labels/times and before/after fields. Both `show event` and filtered lists
  expose evidence without raw secrets or SQL. Event source check is not attestation.
- [ ] Add exact source/type local SECURITY30day and server30day entries; bump existing
  policy versions2→3, preserve old classifications. Test ACK/age/protection gates,
  unknown types unchanged, clock boundaries and new credential gap retention.
- [ ] Dedicated PostgreSQL test migrates first, ingests one valid transition plus
  benign/nonmatch examples, verifies exact Detection link and replay accepted0 /
  duplicatesN, no Candidate/Incident auto-promotion, transaction-isolated correlation
  failure. Never run migration/cleanup tests on the live aegisx database.
- [ ] Run API/PostgreSQL, agent affected policy tests, Ruff/strict mypy and CLI JSON
  shape/security tests. Commit `feat(detection): persist and explain credential transitions`.

### Task 4: Explicit opt-in, upgrade rollback and component-aware CLI

**Files:** create `tools/launcher/src/aegisx_launcher/credentials.py`,
`tests/test_credentials.py`; modify cli.py, installer.py, realtime.py and installer
tests; update agent receipt validation/config and API runtime reader tests.

**Interfaces:** `CredentialManager(root)` with check/status/enable/disable;
public `credentials-check`, `credentials-status`, `credentials-enable --yes`,
`credentials-disable --yes`. Reuse LauncherState lock; user stops service first.
`RealtimeInstaller.install(*, credential_consent:bool=False)` retains default flow.
New `InstallLayout.credential_receipt` property derives a fixed adjacent
`credentials-consent.json`; do not accept arbitrary privileged paths from CLI.

- [ ] RED installer execution tests: no-consent exit2/no writes, active launcher lock
  refuses, old receipt means lifecycle-only, env=true without receipt never activates,
  failed native credential proof/receipt write restores old binary AND both receipt
  bytes/config. No new consent defaults or unexpected service stop/restart.
- [ ] Add strict credential receipt version1 with feature=`credential_changes`,
  consented_at/helper_path/helper_sha256; bind to the installed regular root-owned
  helper and exact cap set, not merely a local candidate's hash. Existing lifecycle
  receipt schema remains unchanged. Activation/config writes participate in the
  existing installer transaction rollback; no ordinary-user shell code runs as root.
- [ ] Add bounded capability/support/proof checks. Credentials-disabled helper keeps
  v1 behavior; opt-in runs BOTH old lifecycle and v2 credential proof before commit.
  If fentry cannot attach inside the cap ceiling, error visibly and retain old setup.
  Disable clears only credential opt-in/receipt, retaining lifecycle helper, state,
  token, DB and journal. No automatic fallback to root Python or broader caps.
- [ ] CLI status/watch parses runtime1 as credential unknown and runtime2 accurately;
  installed consent ≠ active coverage. `credentials-check/status` never start services,
  migrate, request sudo, or rewrite receipts. Simulated state tests cover stale,
  unavailable, permission denied, degraded and healthy independently of lifecycle.
- [ ] Run full launcher/agent/API operator tests, Ruff and strict mypy. Commit
  `feat(cli): manage explicit credential capture consent and health`.

### Task 5: Full acceptance, documentation and review handoff

**Files:** create `scripts/validate-credentials-safely.py` and
`apps/api/tests/integration/test_credential_validator.py`,
`docs/validation/YYYY-MM-DD-credential-change.md`; update docs/event-model.md,
agent.md, aegisx-cli-manual.md, execution/detection coverage, implementation-map.md,
progress.md and plan checkboxes. Do not edit the user's unrelated manual typo.

**Interfaces:** validator entry `main(argv:Sequence[str]|None=None)->int` requires
`--vm-machine-id` matching the running VM's `/etc/machine-id`, a successful
`systemd-detect-virt --vm`, and recorded user authorization identifying that VM as
disposable. Neither flag nor virtualization detection is a security attestation.
Validator requires ordinary-user Python, helper
hash/consent and active credential coverage; produces mode0600 scoped JSON. Fixture
processes/files are owned and bounded; database/journal audit is read-only.

- [ ] Write negative validator tests for daily-host/no-VM, missing receipt/coverage,
  fake healthy lifecycle-only and a backend-only synthetic Event. They must refuse
  native success claims without actual capture. Do not use malware/exploits.
- [ ] VM acceptance: legitimate controlled privilege acquisition/drop/regain, nonleader
  thread change, denied attempt, no-op, namespace0 mapping and UID0 already present;
  exact Event before/after and task identity; low-only matches, no Incident/block;
  ACK/hash/replay, offline buffering and graceful restart identity preservation.
  Measure local/backend latency and resources, disclose capture gaps rather than
  hiding them. Record skips and kernel/distro; second distro pending is a release limit.
- [ ] Run full API with isolated PostgreSQL17 migrated first, agent, launcher,
  Rust tests/fmt/clippy and both native proofs; Ruff format/check, project-configured
  strict mypy, Compose config, foundation, Alembic current/heads/check and git
  whitespace/status. Known old check-name drift is a separate failure, not a pass.
- [ ] One fresh whole-branch reviewer checks the five Review Focus items and spec
  coverage; repair Critical/Important findings with regression tests in one pass,
  rerun affected/full verification. Document remaining Minors instead of review loops.
- [ ] Publish the single feature branch with verified remote SHA and a runnable CLI
  handoff. Stop for user review before main integration/daily-host helper activation.
  Completion requires native VM evidence; otherwise report implemented versus
  unverified portions explicitly. No Policy/Decision or attack blocking work begins.

## Commands and self-review

Run from the implementation worktree unless shown otherwise. Each task's tests must
first fail for the missing behavior, then pass; do not treat missing VM/toolchain as RED.

```bash
uv run --project apps/agent pytest apps/agent/tests -q
uv run --project tools/launcher pytest tools/launcher/tests -q
DATABASE_URL=DEDICATED_TEST_URL uv run --project apps/api alembic -c apps/api/alembic.ini upgrade head
AEGISX_TEST_POSTGRES_URL=DEDICATED_TEST_URL uv run --project apps/api pytest apps/api/tests -q
cargo test --manifest-path components/ebpf-helper/Cargo.toml
cargo fmt --manifest-path components/ebpf-helper/Cargo.toml --check
cargo clippy --manifest-path components/ebpf-helper/Cargo.toml --all-targets -- -D warnings
```

DEDICATED_TEST_URL is a test-only placeholder, never copy the live DATABASE_URL.
Native scripts operate only inside the explicitly authorized VM with its staged
candidate. No native script invocation is authorized just by copying these commands
into the daily host shell. No sudo password from chat/config is used.

Self-review: source semantics/identity/boundedness→Tasks1/2; protocol/failure→1/2/4;
rule/persistence/retention/CLI→3/4; consent/authority→1/4/5; false positives/VM/distro
limits→1/3/5. Signatures and wire labels above are shared by all tasks. Task1 feasibility
is the first independently testable deliverable and a hard stop, not late paperwork.
