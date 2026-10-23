# Progress

## Persistence typed snapshot continuation — 2026-10-23

Branch `feature/persistence-snapshot-acceptance` continues from485f93e. The
ordinary-user acquisition adapter now reuses the agent's strict snapshot schema
through a fixed isolated Python module and private bounded pipes. Boot identity,
native observation/receive interval, and unavailable-source completeness are
checked. A validated snapshot is partial evidence, not installer acceptance.

Review found that an existing interpreter could still lack the decoder or a
dependency. Both real empty-venv regression cases failed before repair; a bounded
module readiness handshake now refuses before privileged acquisition. Timeout,
output overflow, malformed data and child reaping are covered without sudo.

Full agent300passed and launcher401passed.
Ruff format/check passed for61agent/34launcher files; strict mypy passed for
34agent/18launcher source files. No native source, API, database, migration,
installed host configuration or main-branch changes were made. No host acceptance
or full Task2 completion is claimed. Remaining gates: multi-connection admission,
negative peer/sandbox proof, installed freshness/lifetime, the full acceptance
adapter and public lifecycle CLI. Original Persistence Events/rules remain gated.

Deferred Minor review findings: normalize decoder spawn errors, reject arbitrary
unhashable summary categories uniformly, and consolidate historical coordinator
documentation. These do not waive installed acceptance or permit a PASS receipt.

## Persistence verifier installation transaction — 2026-10-22

`feature/persistence-verifier-installation` continues from9565237. Internal
transactions now inspect/stage/backup/restore/remove both collector and verifier.
New receipts are v2 with the exact six roles and verification profile2; coherent
five-role v1 installations can be explicitly upgraded or disabled. Failed upgrades
restore v1 without leaving an adopted verifier. Foreign/partial ownership refuses.

Both ELF dependency closures are prepared. Payload/runtime are revalidated before
start, before boot activation and before receipt. Review exposed two Important
runtime gaps: old-path hashes missed changed loader resolution, and rollback could
restart an old release under changed runtime. Both new regressions failed before
repair. Current checks reinspect both closures and leave recovery protection if
the previous runtime cannot safely restart. Completion uncertainty still preserves
lock/backups without speculative rollback; journal/admission/eBPF are untouched.

Pre-start override validation checks the fixed reviewed file using descriptor-based
no-follow traversal, stable identity and hash. Rootless proc/chroot tests exercise
actual file checks without changing installed host paths. `persistence-check` now
requires both binaries and their dependencies but still says preparation only.

Final verification: launcher393passed; strictmypy17sourcefiles; Ruff check/format
32files; native debug/release105passed/2ignored, fmt/Clippy and whitespace passed.
Actual unprivileged preparation check inspected both built binaries and five
runtime dependencies; it explicitly reported no installation/capture. API/agent/
PostgreSQL suites were not rerun for these launcher-only changes. No full installed adapter,
VerifiedAcceptance, public lifecycle CLI, receipt on this host, Persistence Events
or rules are claimed. This is internal installation integration, not Task2/full
Persistence completion. The approved host consent remains separate from actual
terminal sudo authentication, which has not been performed.

## Persistence systemd compatibility — implementation, 2026-10-22

The user approved the written profile and scoped host installation/test, then
requested prioritizing a usable slice over nonessential polish. Work continues
on `feature/persistence-systemd-profiles`; main and unrelated edits are untouched.

- Native entrypoints now disable core dumping; scanner/supervisor recheck after
  capability reduction, and scanner/verifier filters allow the getter, not setter.
  A disposable non-dumpable process crash fixture verifies no core flag; no
  installed-root crash or host dump policy change is performed.
- Native selection accepts only strict/no-drop-ins or the exact reviewed path;
  actual policy validation pins root-owned file metadata/hash and rechecks it.
  Manager effective properties enforce bounded kill/abort behavior. The owned
  template makes these termination settings explicit; distro files are untouched.
- Acquisition report/profile 2 carries policy evidence; Python rejects downgraded,
  mismatched, malformed and unsafe evidence. Control/collector protocol remain v1.
- Current checks: launcher375passed; native debug/release105passed/2ignored;
  Ruff check/format31files, strictmypy17sourcefiles, native fmt/Clippy passed.
  Fresh review found no concrete authorization bypass and one important test gap.
  Added literal-path/rootless chroot tests for symlinked ancestors/final component,
  unsafe ancestors, changed bytes and identical-content inode replacement. A
  deliberate missing-recheck mutation failed, then the restored real code passed.
  This is NOT complete installed acceptance.

Two minor findings are deferred per the user's progress-first instruction:
nonblocking rejection of a privileged FIFO replacement (current watchdog still
fails closed), and shared native/Python literal parity vectors (both current
validators have independent positive/negative tests). Neither is a newly granted
permission or a reason to broaden scope. Full installed testing remains required.

The existing full acceptance adapter, receipt2/lifecycle integration and original
Persistence Tasks3–6 remain unfinished. `sudo -n true` requires authentication;
no chat password was used, no installed artifacts or systemd policy changed.
API/agent/PostgreSQL/Compose tests are not newly claimed for this checkpoint.

## Persistence systemd compatibility — written proposal, 2026-10-22

The user approved the controlled Fedora-profile direction. The
[written amendment](superpowers/specs/2026-10-22-persistence-systemd-compatibility-design.md)
is saved on `docs/persistence-systemd-compatibility` from `53c985b` and awaits
written-spec review; it is not source implementation or host-install consent.
It defines strict/no-drop-in and exact-hash Fedora profiles, actual effective
settings, report/profile version 2 and mandatory non-dumpable native processes.

Read-only source/host checks confirmed that the owned template currently sets
LimitCORE=0 but not dumpable=0, and this host pipes core dumps to systemd-coredump.
Primary documentation says the zero core-size limit alone is insufficient for
piped dumps. The proposal therefore checks abort/kill behavior as well as file
identity; it does not merely whitelist a known path/hash. No crash, sudo,
unit/sysctl change or new privilege was performed. Code tests are not newly
claimed for this documentation-only checkpoint. Full acceptance, receipt/lifecycle
integration and original Persistence Tasks 3–6 remain incomplete/gated.

## Persistence coordinator hardening — 2026-10-22

Branch `feature/persistence-verifier-hardening` from `599c310`; main/user changes
are preserved. The three deferred coordinator findings are fixed: confirmed
pre-READY exit-2 refusal is not promoted to uncertain completion; unavailable
sources still require the approved private placeholder inode type; wrapper waits
recheck BOOTTIME in at most 50 ms slices. Five new cases reproduced the old
behavior before repair; two extra recovery/temporary-file upgrade regressions
confirm that completed rejection rolls back while restore failure stays protected.

Full launcher tests: **348 passed**. Ruff check/format (30 files) and strict mypy
(16 source files) passed. Native, API/agent/PostgreSQL, release and Compose checks
are not newly claimed for these Python-only changes. No sudo, host installation,
unit start/config change or installed acceptance occurred.

[The current acceptance gate audit](validation/2026-10-22-persistence-acceptance-gates.md)
separates unfinished implementation (typed/full adapter, receipt v2, integration)
from the host policy decision. The global Fedora service drop-in still exists;
fixed installed artifacts and socket remain absent. Supporting that service
profile requires an explicit approved compatibility-policy change, not silently
ignoring overrides. Original Persistence Task 2/full acceptance is not complete;
original Tasks 3–6 remain blocked. No new completion estimate follows from counts.

## Ordinary-user verifier coordinator — 2026-10-21, Task 2 in progress

Small stacked branch `feature/persistence-verifier-coordinator` from `2d516ff`.
Added strict native-report decoding through the existing process-profile proof,
private-view/source coherence checks and real pipe/socket session coordination.
Separate terminal sudo authentication and fixed trusted native invocation are
library-only; no host installation, native privileged launch, CLI enable wiring,
receipt v2 or new permission has been performed. See [implemented boundary and
remaining gates](persistence-verifier-coordinator.md).

Typed acquisition and raw snapshot response are deliberately not an installer
proof digest. Full installed acceptance remains absent, original Persistence
Task 2 is incomplete, and original Tasks 3–6 stay blocked. Recovery tests exercise
real temporary upgrade files: unknown native completion preserves lock/backups,
the old receipt and admission state rather than racing file rollback. The Fedora
global service drop-in refusal is unchanged. Final review/verification is in
progress; full-plan acceptance is not claimed.

Independent review found one Important recovery-boundary defect; four new tests
reproduced final-mask/constructor/handoff interruptions before the repair. All
four now pass, and a temporary-file installer regression confirms interrupted
public acquisition cannot trigger blind rollback. Three Minor findings remain
documented in the coordinator guide; the full adapter/receipt/host gates remain
pending. Final launcher suite after the repair: **341 passed**. Fresh native debug
suite: **99 passed, 2 ignored** (host-manager tests not rerun in this checkpoint).
Launcher Ruff check/format (30 files), strict mypy (16 source files), and
`git diff --check` passed. Native production source is unchanged from `2d516ff`;
release/Clippy and API/agent/PostgreSQL/Compose were not rerun in this checkpoint.
Those remain part of full-plan verification, not implied by the local test counts.

## Native verifier acquisition checkpoint — 2026-10-21

The user's go-ahead approved implementation of the written acquisition plan.
Work is isolated on `feature/persistence-native-verifier` from `86000b2`; main's
unrelated changes are untouched. Native entrypoint/session, system-manager
selection, pinned process/namespace evidence and complete bounded private-view
inspection are implemented. See [scope, protocol and remaining gates](persistence-native-verifier.md).

Independent review identified two Important protocol/deadline defects. New tests
reproduced both before repairs: observation now includes serialization/output in
its own budget, conservatively capped by process birth plus the unchanged
two-second request window; FINISH requires EOF and rejects trailing bytes. The
same repair pass includes exact JSON-array inventory accounting and bounded
pre-READY failure categories. Review also confirms that the authenticated root
system bus is part of the native TCB, not contained merely by two capability bits.

No root install, sudo, service/config mutation or installed acceptance occurred.
The local Fedora global service drop-in is currently refused, not silently
whitelisted. Coordinator/full-proof validation, receipt v2 and consent CLI are
still absent. This is **not** completion of the original Task 2 or the entire
new verifier plan; original Tasks 3–6 remain blocked. Verification results for
this checkpoint:

- Native `cargo test` and `cargo test --release`: each **99 passed, 2 ignored**.
  Both ignored read-only host-manager tests were then explicitly run: **2 passed**.
  Rootless assembled collector/scanner observation is covered; no installed-root
  acceptance is implied by these counts.
- Native `cargo fmt --check` and all-target Clippy with `-D warnings`: passed.
- Full launcher suite: **305 passed**. Launcher Ruff check/format (27 files) and
  strict mypy (15 source files): passed. No launcher source changed here.
- `git diff --check`: passed. API, agent, PostgreSQL/migrations and Compose were
  not rerun for this isolated native checkpoint; full-plan verification is pending.

Host installation is not authorized by code approval. Even with later consent,
the observed global service drop-in must be reviewed under the approved effective
unit-policy boundary before real acceptance; widening that policy is not part of
this checkpoint. The private native wire protocol is implemented/tested, not yet
integrated with the installed `aegisx` command.

## Native verifier implementation plan — historical review checkpoint, 2026-10-20

The user approved the written acquisition direction/spec and requested faster
execution. The [ordered plan](superpowers/plans/2026-10-20-persistence-verifier-acquisition.md)
groups work into native acquisition, ordinary-user/full-acceptance coordination,
transaction/consent integration and consented host verification. It preserves
inline execution with one final review and requires plan review before code.
No product source, dependency or privilege changes have been made. The local
`libsystemd.pc` development metadata is absent; the plan uses the existing native
runtime SONAME without silently installing development packages. Task 2 and its
installed acceptance gate remain incomplete.

## Native verifier acquisition amendment — draft, 2026-10-20

The user approved the one-shot native verifier direction and necessary elevated
rights, not permanent root for agent/Python or host installation. A separate
documentation branch contains the [written amendment for review](superpowers/specs/2026-10-20-persistence-verifier-acquisition-design.md).
It specifies a fixed trusted executable, temporary inspection capabilities,
ordinary-user client coordination, bounded native acquisition, consent/receipt
v2 changes and recovery on uncertain completion. It does not implement any of
these changes or weaken the original full sandbox acceptance gate. Task 2 remains
incomplete and Tasks 3–6 remain gated. Written-spec review precedes a new plan.

## Persistence installed verifier — acquisition gate, 2026-10-20

Task 2 remains incomplete. Read-only host checks confirmed ordinary-user access
to `/proc/self/ns/mnt`, but namespace/FD inspection of PID 1 fails with errno 13.
The fixed Persistence helper/unit files are absent and the socket load state is
`not-found`; no installed-helper acceptance was run. PID 1 is only an access
characterization, not the target helper or a sandbox compatibility verdict.

The current observer/worker adds no rights and refuses root Python. The approved
design requires independent privileged evidence but has no specified acquisition
interface. Connecting these ordinary-user components alone cannot finish that
gate. A one-shot native acceptance verifier is recommended for design review,
not implemented or installed. See [evidence and alternatives](validation/2026-10-20-persistence-verifier-acquisition-gate.md).

No source changes, sudo, service/capability/config changes or new tests were made
for this investigation. No rule or journal integration started; Tasks 3–6 stay
gated. Only documentation/whitespace checks apply to this report, not a fresh
claim about the earlier test suite. The conditional 3–5 day estimate is not a
commitment while acquisition design/host feasibility remains unresolved.

## Persistence observation worker — 2026-10-20, Task 2 still incomplete

Small stacked branch `feature/persistence-observation-worker` from `d36dab0`:
owned unprivileged subprocess execution around the existing procfs reader. See
[worker contract](persistence-observation-worker.md) and [branch map](development-branches.md).

- Fixed isolated Python module, clean environment, no shell or privilege increase;
  shared UID/GID/saved-ID/selection/ABI checks run before spawn and in the child.
- Parent enforces one absolute running-worker deadline with nonblocking bounded
  output, requires successful exit and rejects malformed/conflicting IPC records.
- Catchable failures/interruption kill/reap only the owned worker and close its
  channel. Unconfirmed cleanup retains Popen ownership and reports explicit failure.
- Child self-timer covers normal running reads after startup. Process creation,
  scheduling and uninterruptible kill/reap delays are not hard realtime guarantees;
  startup before self-timer arming and whole installed service lifetime remain gates.
- Fixed the prior extreme-integer deadline diagnostic (RED→GREEN) as part of shared
  parent/worker budget validation. NUL result metadata rejection also observed RED→GREEN.
- Independent review found three important interruption/alarm bugs; regressions
  reproduced them before repair. Preserve child ownership through interrupted
  construction/cleanup, defer SIGINT across handle transfer and unblock inherited
  worker SIGALRM. Real SIGINT coverage confirms parent mask restoration.
- Fresh full launcher verification: **305 passed** (31 worker and 31 observer
  cases); Ruff format/check, strict mypy (15 source files) and whitespace passed.
  No API/agent/native/PostgreSQL changes; those suites were not rerun here.

No installed acceptance, root metadata access, service/CLI enable, rule, journal or
Incident change. Task 2 remains incomplete; Tasks 3–6 stay gated. This is a bounded
development component, not installed service acceptance or a new user command.

## Persistence process observer — 2026-10-20, Task 2 still incomplete

Created `feature/persistence-process-observer` from `3662286`, only for pinned
ordinary-user kernel metadata acquisition. See [branch map](development-branches.md)
and [reader contract](persistence-process-observer.md).

- Pin pidfd/procfs/namespace handles; bind pidfd identity to the procfs view and
  recheck incarnation, cgroup and liveness around two samples. Verify filesystem
  types, enforce bounded reads/exact FD inventory, and never follow FD targets.
- Return only the existing typed process evidence. No sudo, root Python, target
  mutation, full-proof digest or installed-service discovery/enable is added.
- Real owned-child tests cover successful acquisition. Fault tests cover process
  exit, denied access, fake procfs, byte/time bounds, changed namespace and resource
  cleanup. The pidfd/procfs binding regression was observed RED then GREEN.
- Independent review reproduced missing GID/saved-ID refusal; added tests observed
  RED then GREEN after repair. Also reject incompatible native statfs ABI before I/O.

The observation budget is cooperative, not hard syscall cancellation. Privileged
helper metadata access still needs a separate authorized acquisition path; do not
run this Python module as root. Full installed sandbox acceptance and Tasks 3–6
remain gated. A minor internal oversized-integer deadline diagnostic is documented.
Fresh verification: **273 launcher tests**, including **30 observer tests**;
Ruff format/check, strict mypy (14 source files) and whitespace checks passed.
No main merge/push or host service changes were performed; API/agent/native/eBPF
code is unchanged and those suites were not rerun for this launcher-only branch.

## Persistence process-boundary validator — 2026-10-20, Task 2 still incomplete

Split the next component onto `feature/persistence-sandbox-verifier`, stacked on
installer checkpoint `bbdb88e`; no CLI, rules, journal/schema or host changes.
See [the component boundary](persistence-process-proof.md).

- Pure validation of two supplied kernel observations per role: stable PID/start
  time/parent, exact capability sets, NoNewPrivs/seccomp mode, one thread, expected
  service cgroup and namespace topology, and only the permitted FD 3.
- Match scanner socket inode and separately supplied admission inode/mount identity;
  reject missing/duplicate/oversized evidence, PID reuse and outside descriptors.
- Return a typed partial result, not the installer's full-proof digest. This module
  does not acquire trusted host evidence, inspect mounts/filter contents, run sudo
  or establish actual installed sandbox acceptance.
- Tests include hand-derived malformed/benign profile variants and real read-only
  local proc stat/fdinfo parsing. Initial tests failed before implementation; a
  malformed multi-character state regression also failed before repair.

Fresh verification: **243 launcher tests**, including **64 process-proof tests**;
Ruff format/check, strict mypy (13 source files) and whitespace checks passed.
Independent read-only review reran all 64 focused tests and reported no findings.
API/PostgreSQL/agent/native code were unchanged and their suites were not rerun in
this branch. Existing evidence, Incident semantics, realtime helper and installed
CLI remain unchanged. Tasks 3–6 stay gated by the missing full installed-service proof.

## Persistence installer transactions — 2026-10-20, Task 2 still incomplete

Implemented the internal fixed-path install/upgrade/disable transaction engine,
not exposed through enable/disable CLI and not installed on the host. This
supersedes the previous entry's missing transaction/rollback code, not its
installed-sandbox acceptance gate. See [transaction contract](persistence-installer.md).

- Explicit confirmation, nonroot Python orchestration, absolute trusted tools and
  sanitized sudo environment; no supplied password stored or editable code run as root.
- Stage/hash five fixed files before quiescing the old collector, preserve verified
  backups, reload systemd, provision admission state without truncation, temporarily
  start for required verification and only then enable boot/commit a private receipt.
- Guard parent paths, modes, links/capabilities, boot-enable links and effective
  systemd ownership/overrides. Reject duplicate receipt keys and adoption of another
  UID's root policy. Revalidate receipt parents and final hashes before commit.
- Restore old files, exact receipt and previous lifecycle state on completed-command
  failures. If stopping fails or privileged-command completion is uncertain, retain
  lock/backups instead of racing live work. Post-commit cleanup never attempts an
  impossible rollback after backup deletion. Stale transactions require manual recovery.
- Disable preserves local journal/evidence, realtime consent, eBPF helper and admission
  bytes. An absent installation is an idempotent no-op. No recursive data deletion.
- Tests reproduced first-install missing-unit failure, unsafe receipt/policy adoption,
  rollback replacing possibly live files, and committing after ineffective enable or
  post-verification payload change. Added regressions and verified repairs.

Fresh verification: **179 launcher tests** (including **52 transaction tests**),
**291 agent tests**, **79 native tests**; launcher/agent Ruff format/check and strict
mypy (12/33 source files), Cargo format/Clippy. Read-only development preparation
passed with three root-controlled dependencies. `git diff --check` passed.
API/PostgreSQL/migrations/eBPF source were unchanged and not rerun.

Remaining: real bounded installed-sandbox verifier, CLI integration/consent, target
systemd/SELinux compatibility and consented installed-service acceptance. Fixture
proof digests are not real sandbox acceptance. No sudo, host service installation,
merge or push was performed. Tasks 3–6 stay gated; main is unchanged.

## Persistence installer preparation — 2026-10-19, Task 2 still incomplete

Added unprivileged artifact/runtime inspection and deterministic socket/service
preparation, plus a read-only development `persistence-check` command. This is
preparation code, NOT a completed privileged installer or enabled Persistence.

- Inspect a pinned regular ELF file without executing it: invoking-user ownership,
  no writable/set-ID/file-capability artifact, native x86_64 interpreter, bounded
  size/hash/metadata, and unchanged inode/metadata through inspection. O_PATH
  validation precedes readable reopening, so FIFO/device artifacts are not opened
  for reading. Cargo's ordinary hard-linked release artifact is supported.
- Use root-controlled distro `readelf`/`ldconfig` with a clean environment, bounded
  output/time and owned-child cleanup; never `ldd`, loader execution or an artifact
  self-test. Recursively inspect root-controlled cached dependency variants and
  fingerprints, reject unresolved dependencies/custom loader hooks, validate all
  symlink traversal components and reject nonempty global preload configuration.
- Render fixed Accept=yes / MaxConnections=1 socket and service definitions from
  a validated numeric nonroot UID. The service requests the approved temporary
  four-capability setup boundary, no ambient capabilities, private namespaces,
  own-cgroup cleanup/deadlines and writable admission-file exception. Distro
  systemd's parser accepts the generated definitions; the undeployed ExecStart
  path is the explicitly allowed missing-executable diagnostic, not host proof.
- Independent review reproduced a malformed DT_NEEDED omission using patched ELF
  bytes. The parser now rejects every malformed/unconsumed dependency entry;
  literal and real patched-ELF regressions cover it. Device-readable-open and
  malformed dependency regressions were observed RED then GREEN.
- CLI checks run before .env/database/launcher-state setup and report preparation
  only. They do not write consent, install files, call sudo/systemctl, enable
  capture or claim installed sandbox readiness.

Fresh verification: 127 launcher tests, Ruff format/check, strict mypy (11 source
files); native 79 tests, Cargo format/Clippy; agent 291 tests. Actual development
helper preparation passed with three root-controlled runtime dependencies.
API/PostgreSQL, migrations and eBPF were unchanged and not rerun.

Remaining Task 2: privileged install/upgrade transaction, persistent runtime-file
provisioning, explicit consent/receipt, enable/disable/rollback and actual service
acceptance. No privilege installation or host service mutation was performed;
Tasks 3–6 remain gated and main is unchanged.

## Persistence native runtime assembly — 2026-10-19, Task 2 still incomplete

Completed the native assembly layer on `feature/persistence-evidence`; the earlier
primitives-only checkpoint below is superseded. The binary now calls the guarded
runtime, but no service, installer, consent receipt or new user command is installed.
Ordinary invocation and caller-supplied paths fail closed.

- A fresh private mount/PID/network namespace precedes fixed-source pinning.
  Bounded mountinfo checks reject nested mounts; source failures remain incomplete
  per-scope evidence, never successful empty placeholder snapshots.
- Anonymous descriptor-only mounts build a read-only root containing the three
  allowed config scopes, private boot ID and only the worker's proc status/FDs.
  Outside descriptors are closed before dropping capabilities and installing the
  scanner seccomp filter. No host staging files or credentials are exposed.
- A zero-capability supervisor retains only the admission lease and can wait for
  or kill only its own unreaped child. Parent-death signaling plus a pidfd race
  check prevent an orphaned worker; deadline/error exits release the lease.
- Independent review identified two timing bugs: bootstrap work preceded the
  watchdog, and scanner budgeting restarted after setup. Added an 8-second
  process-local kernel SIGKILL timer at runtime entry and passed the original
  start into the shared 5-second collection budget. Both regressions were observed
  RED before repair and GREEN afterwards.
- Rootless real-kernel fixtures cover valid scanning, missing/nested roots, wrong
  peer, malformed/silent request, owned-worker timeout, expired scan budget,
  read-only/hidden paths, FD closure and supervisor syscall restrictions. Fixture
  responses contain fingerprints, not raw configuration text.

Verification: 79 native tests (78 library + 1 binary entrypoint), in both debug and
optimized release builds; Cargo format/check
and Clippy with warnings denied; 291 agent tests, Ruff format/check and strict mypy
on 33 source files. API/PostgreSQL, launcher and eBPF were unchanged and not rerun.
Rootless fixtures are not installed root-service or protected-host acceptance.

Remaining: consent installer/systemd lifecycle/rollback and actual service sandbox
acceptance, then Tasks 3–6 (atomic baseline/journal/Event admission, Detection rules
and integration). No sudo, host permission changes, schema/Event/Incident changes,
AI, UI or blocking were performed. This is NOT deployed Persistence detection.

## Persistence bootstrap primitives — 2026-10-19, implementation in progress

Implemented native source pinning/revalidation, descriptor-based read-only mount
primitives, connected-socket activation, capability reduction and an x86_64
scanner seccomp allowlist. This is code and real-kernel fixture validation, but
not an enabled collector or a complete Task 2 sandbox.

- `sources.rs` pins only three fixed roots with O_PATH/openat2, validates inode
  type and mount identity, and detects observed replacement before handoff.
  Missing/unsafe scopes remain explicit failures, not complete empty snapshots.
- Detached mounts are cloned from descriptors, made read-only/nodev/nosuid/noexec
  and attached by descriptor. A rootless user/mount namespace test verifies reads,
  EROFS writes and fresh crontab content after replacement in a new view.
- `activation.rs` adds actual-PID connected-stream activation checks, kernel peer
  UID and endpoint validation. The old listener primitive is not the new bootstrap
  entrypoint; main remains disabled until runtime wiring/acceptance is finished.
- `privileges.rs` reduces the exact four-capability setup boundary to scanner
  DAC_READ_SEARCH or zero-cap supervisor, locks securebits and sets no-new-privileges.
  Real user-namespace tests check masks and direct capset rejection of regain.
- `syscall_filter.rs` rejects writes, mutations, exec, namespace operations and
  new sockets by default. Filtered-process tests verify read-only file access and
  existing snapshot transport. A real transport failure traced to denied FIONBIO;
  only that ioctl operation is now admitted, not arbitrary device ioctls.
- Independent review found a test deadline/child-cleanup gap. Added one absolute
  parent deadline, cleanup guard and a regression observed RED with unbounded wait
  then GREEN with deadline enforcement. Review also prompted direct capset-regain
  assertions rather than relying on wrapper failure at securebits.

Fresh verification: native 70 passed, Cargo format/Clippy clean; agent 291 passed,
Ruff format/check and strict mypy clean (33 source files). API/PostgreSQL, launcher
and eBPF helper were unchanged and not rerun in this checkpoint. Rootless namespace
tests do not prove installed root-service confinement or protected-root coverage.

Remaining Task 2 work: full private-root/PID/proc construction, nested-mount
rejection, outside-FD closure, wait-only supervisor filter and lifecycle wiring,
consent installer/rollback and actual service acceptance. No sudo, privilege
installation, schema migration, Event/rule/Incident change, new command or runtime
enablement was performed. Tasks 3–6 remain gated by that real sandbox acceptance.

## Persistence sandbox amendment — 2026-10-15

The user approved continuing the native bootstrap direction in chat. The
[written amendment](superpowers/specs/2026-10-15-persistence-bootstrap-amendment-design.md)
now defines per-connection source pinning, fresh descriptor-based mounts,
temporary setup capabilities, irreversible scanner/supervisor privilege reduction,
connected-socket activation, deadlines, failure behavior and required host proofs.
Written review and the corresponding implementation-plan update remain pending.

This checkpoint changes documentation only. No product source, service, capability,
schema, Event/rule or Incident semantics changed; no privileged probe or new test
suite was run. Task 2 remains incomplete and Tasks 3–6 remain gated. Existing
verification counts below are historical, not results for the proposed bootstrap.

## Persistence sandbox predicates — 2026-10-13, design gate

Added tested read-only startup guard predicates for actual identity/prctl state,
bounded capability/status parsing, read-only mount flags, hidden credential/home
paths, memory limit, dangerous-operation denial and external socket denial. They
remain library code: main is still disabled, with no service or privilege installed.

Native: 53 passed, Cargo fmt/Clippy clean; agent: 291 passed with Ruff format/check
and strict mypy clean. API/PostgreSQL and launcher were not modified or rerun.

**Task 2 is paused on a security-boundary issue:** plain systemd bind source
resolution follows symlinks before the helper's O_NOFOLLOW scanner can inspect the
original path. Read-only mounts and startup negative checks cannot recover that
provenance. No unsafe service was installed; this is a source-inspection finding,
not a claimed root-host reproduction. Install-time checks alone do not remove the
race. See the [gate record](validation/2026-10-13-persistence-sandbox-gate.md).

A fixed no-follow root-pinning bootstrap is a proposed design amendment, not an
approved or implemented privilege expansion. Stop before runtime installation or
Tasks 3–6 until an equivalent source/freshness boundary is defined and approved.
No Incident, rule, response, AI or UI behavior changed.

## Persistence access/activation guards — verified primitives, not deployed

The isolated branch adds strict root-policy loading, a persistent global scan gate,
and fixed-endpoint systemd activation validation. These are library primitives;
the production binary still exits unavailable and does not invoke them yet.

- Policy accepts only version 1 and one explicit non-root authorized UID. Bounded
  reads require a regular, single-link, correctly owned file and non-writable parent;
  symlinks, special files, unsafe modes and changed metadata fail closed.
- The gate retains an OS file lock, reserves admission before collection, persists
  boot ID/boottime, and permits another admission only at or after 30 seconds.
  A new boot resets the interval; same-boot clock regression and malformed state
  reject admission. Missing state is not silently created by this primitive.
- A reproduced torn-record regression could masquerade as a different boot ID.
  The repaired bounded record checks SHA-256 before interpreting its fields. This
  detects corrupt/interrupted writes, not tampering by a privileged writer.
- Activation requires root/PID 1 and exact one-FD activation metadata, then checks
  the actual kernel socket domain/type/listening state, creator UID and fixed path.
  Socket duplication preserves the manager's original descriptor. It does not
  prove the remaining filesystem, syscall or capability sandbox restrictions.
- Fresh verification: native 47 passed, Cargo format/Clippy clean; full agent 291
  passed, Ruff check/format and strict mypy passed (33 source files). New policy/rate
  and activation success tests failed against stubs before implementation; the
  torn-record test failed before its repair. No API/PostgreSQL or launcher change
  was made in this checkpoint and their suites were not rerun.
- Task 2 is still incomplete: native entrypoint wiring, fixed sandbox/runtime view,
  installer/consent/rollback and actual privileged acceptance remain. Tasks 3–6
  have not started. No sudo, installation, Event/rule integration, evidence reset,
  Incident policy change or blocking was performed.

## Detection coverage research — 2026-10-09

Compared 14 MITRE ATT&CK topics with the actual registry, schemas, process/socket
collectors and realtime BPF evidence. [Research matrix](detection-coverage-research.md)
separates observed exec/listener context from missing auth/file/memory/credential/DNS
evidence. Recommended order: finish the approved Persistence pipeline and safe demo,
then select one separately designed pack. Corrected the backlog's future correlation
hypotheses so they are not presented as implemented strategies.

This checkpoint changes documentation only: no new rule, collector privilege,
correlation/Incident behavior or response. Existing test counts below are previous
verification, not a new suite run or a malware-detection benchmark.

## Persistence transport primitives — in progress, not deployed

The isolated branch now has an async single-flight client with root-owned endpoint
checks and kernel peer-UID verification. Snapshot frames are length-bounded; wrong
versions, partial/oversized frames, conflicting scan replay, timeout and cancellation
fail safely. Native connection handling checks peer credentials before any collection,
accepts only strict snapshot/status requests and never executes a second request.

- Native request and response I/O uses nonblocking sockets and absolute deadlines.
  A real slow-reader regression exposed blocking writes outliving socket timeout;
  the repaired poll/deadline adapter passes, along with silent/dripping-peer cases.
- Native suite: 33 passed, Cargo fmt and Clippy clean. Agent suite: 291 passed;
  Ruff format/check and strict mypy passed on 33 source files.
- Success-path socket fixtures deliberately substitute local test trust; actual
  unprivileged peers are rejected as root helpers. These tests are not installed
  root-service/sandbox acceptance.
- At that checkpoint Task 2 remained incomplete: root-owned policy, global rate gate, socket activation,
  sandbox/installer/consent and real privileged acceptance are not implemented.
  The production binary still exits unavailable; no service or privilege was installed.
- Added a [submission demo guide](thesis-demo.md) for the already available baseline,
  so users can test existing exec evidence without waiting for Persistence. Its
  harmless host demo was not rerun in this scanner/transport checkpoint.

## Persistence scanner/protocol — first implementation slice

Implemented on `feature/persistence-evidence`, not merged or installed. Native
descriptor-relative fixed-root reads fingerprint regular files and link bytes;
symlinks are never followed and incomplete/error scopes cannot become empty
complete snapshots. Bounds cover file size, aggregate reads, enumeration, elapsed
time and encoded response. Python validates strict scan/scope identity and bounded
immutable fingerprints, rejecting duplicate JSON keys, traversal, malformed data
and raw configuration fields without exposing rejected values in tracebacks.

- TDD: 11 native scanner cases failed against a stub before implementation;
  bounded encoding also failed before its implementation. Final native suite: 24
  passed; cargo fmt/clippy passed. Initial Python stub failed all 44 cases;
  explicit bool/version, serialization and safe-error regressions were repaired.
- Final agent suite: 279 passed (61 new protocol cases), Ruff format/check and
  strict mypy passed on 32 source files. Read-only Rust-to-Python host inspection
  accepted three scopes: systemd 90 entries, system crontab 1, cron.d 1.
- Focused security review found and repaired cross-scope entry accounting,
  whole-scan timeout coherence, scope-specific protocol coverage and a special-file
  substitution race. An actual FIFO/inotify regression proves the substituted
  FIFO is not opened for reading. Validated regular inodes are pinned with O_PATH
  before reopening through the helper's own FD; the restricted runtime view must
  support that route without exposing host process data in the next sandbox gate.
- No sudo, service installation, baseline migration, ingestion/rule registry or
  runtime capture integration was performed. No new Incident policy or blocking.
- Installer/sandbox acceptance, atomic Event/baseline admission, two persistence
  rules and end-to-end CLI proof remain outstanding. The current helper binary
  deliberately exits with an unavailable-transport message; the `inspect` example
  is an unprivileged development diagnostic, not a deployed collector.

## Submission-first Persistence implementation preparation

The user approved the read-only privileged Persistence design on 2026-10-09
and prioritized a submission-ready Linux monitoring/detection slice over later
commercial features. The [implementation plan](superpowers/plans/2026-10-09-persistence-evidence-foundation.md)
covers scanner/protocol, authenticated sandbox installation, atomic journal
baseline, typed Events/two low-context rules, existing CLI integration and safe
end-to-end acceptance. Native execution has started in an isolated worktree;
the scanner/protocol slice above is verified but not a deployed feature. No
privilege was installed, no Incident policy changed and no blocking/AI/new UI
was added.

## Verified baseline checkpoint

Fresh pre-commit verification on 2026-10-09: API/PostgreSQL 246 passed,
agent 218 passed, isolated launcher 95 passed; all Python Ruff format/check and
strict mypy checks passed. Alembic remains at the single 0007 head. Compose and
foundation checks passed. The native helper was unchanged and was not retested
in this checkpoint. Unrelated user edits remain outside the commit.

[Repeatable verification commands](validation/2026-10-09-baseline.md) preserve
live evidence and require a dedicated PostgreSQL test database. Persistence
deployment still requires sandbox and end-to-end acceptance; no new Incident
policy is implemented.

## Realtime journal throughput hardening

Status: complete and verified on 2026-10-09;
final-code real-host acceptance is recorded in the report below.

- Confirmed that each lifecycle append scans the complete retained journal to calculate
  payload quota. The real 65,567-row journal showed a full-table SUM scan with median
  16.805 ms over 100 reads. A scratch production-store probe measured append median
  0.115 ms at 100 retained rows versus 5.136 ms at 20,000 ACKED rows.
- Added an exact connection-local usage cache checked inside the SQLite write transaction
  and invalidated by external commits, own mutations, rollback, maintenance and restart.
  Commit publication uses the pre-commit data version to avoid blessing stale usage.
- Review found an existing quota-prune/retry collision amplified by caching. Incoming
  batch/gap-report IDs are now protected from automatic pruning, preserving ACKED state
  and exact quota admission. A failing regression was reproduced and repaired.
- Same scratch workload at 20,000 retained rows: median append 5.136 -> 0.123 ms
  (about 42x in this run); 100 rows remained 0.115 ms. No schema/protocol, checksum,
  FULL durability, Event/Detection/Correlation/Incident, ACK-order or timeout change.
- Agent: 218 passed including 11 new cache/quota tests; API/PostgreSQL: 246;
  isolated launcher: 95. Ruff format/check and strict mypy passed (29/58/9 files).
  Alembic current/heads remain 0007; Compose config and feature whitespace checks passed.
- First safe host run passed 11/11 fixture groups and all 127 Events/checksums/ACK/data
  equivalence, zero thread Events and no new gaps alongside full API tests. After a
  final-source restart, the second run again passed all 127 Events/11 groups with no
  new gaps while the final 246/246 API/PostgreSQL suite ran concurrently.
- [Diagnosis and repair record](validation/2026-10-09-realtime-throughput-diagnosis.md)
  includes measurements, safety boundaries and limitations. This fixes a demonstrated
  bottleneck, not proof of all timeout causes or unlimited endpoint capacity.

## First bounded Execution Behavior Pack

Status: complete, verified and independently reviewed on 2026-10-09; final acceptance report
is in [the validation record](validation/2026-10-09-execution-behavior.md).

- Default registry now includes `EXEC_TEMP_PATH` (low/10), `EXEC_TEMP_PATH_UID0`
  (medium/20) and `EXEC_FD_PATH` (low/10) alongside `LISTENER_OPENED`.
  Complete realtime identity/source and unambiguous absolute invocation paths are
  required; UID branches are exclusive. These are contextual signals, never malware,
  fileless or privilege-escalation proof. Current UID is real UID, not effective UID.
- Event UUID retry, Event/Detection transaction and evidence links remain unchanged.
  Reasons safely bound path excerpts; full paths stay in Events. No database migration,
  collector privilege change, Incident 6A change, correlation strategy or blocking.
- Added malformed/boundary/benign unit tests, real PostgreSQL ingestion/replay tests
  and real-repository Textual drill-down. API: 246 passed; agent: 207; launcher: 95.
  Ruff format/check, strict mypy (58/29/9 source files), Alembic head 0007, Compose
  validation and feature-path whitespace checks passed. Unrelated user edits are retained.
- Harmless host fixtures exercise normal, temporary-path and FD-path `/usr/bin/true`;
  UID-0 is synthetic only. Early runs captured all 10 fixture lifecycle Events with
  two low/10 Detections, no normal-program Detection, and no linked Candidate/Incident.
  The final harness checks complete identity, expected source paths and runtime samples.
  Final-code host proof also passed all three fixtures/10 Events/two low matches with
  zero new gaps and healthy lost=0 samples; final concurrent API suite passed 246/246.
- Under concurrent full-suite/tooling load, a later reconciliation timeout/fallback
  occurred and was recorded as a coverage gap. This capacity limitation is not fixed
  by these rules; no loss-free endurance or universal malware coverage is claimed.
- [Execution guide](execution-behavior.md) and the CLI manual include exact meanings,
  limitations and the safe test command. Response, AI and later attack packs remain absent.

## Realtime reconciliation race repair

Status: complete and verified on 2026-10-07, including two fresh safe-host runs and a concurrent
full API/PostgreSQL suite load run.

- Periodic snapshots no longer block lifecycle journaling/ACK. A post-snapshot HEALTH ordering
  fence freezes a finite produced watermark and waits for that prefix to be consumed; newer Events
  can continue arriving. One snapshot task, four-heartbeat deadline, and session cleanup remain
  bounded. Real missing starts still open a coverage gap; no warning/evidence check was suppressed.
- EXIT-during-scan preserves evidence long enough for comparison. Review exposed a stale-PID
  false-negative in simple retention; kernel incarnation-to-`/proc` start-tick matching now rejects
  distinct-incarnation reuse, missing metadata, and ambiguous matches. Canonical Event identities
  and Detection/Correlation/Incident semantics are unchanged; no migration or privilege change.
- The first attempted empty-queue fence was rejected after a real-host run timed out under full
  test load. The failed artifact is retained. The final-code first run passed 11/11 harmless fixture
  groups, all 127 lifecycle Events/checksums/ACK/backend equivalence, zero thread Events, zero gaps,
  one low Detection/Candidate, and no high-risk benign result. A second run alongside all 193
  API/PostgreSQL tests also passed all 127 Events and recorded zero gaps. Network remains polling.
- Agent: 207 passed; API with dedicated PostgreSQL: 193 passed; isolated launcher: 95 passed.
  Ruff/strict mypy, Alembic head `0007`, Compose config, and whitespace checks passed. Native proof
  passed 128 processes, zero reported ring loss, capability drop, and owned-helper cleanup.
- [Repair and evidence report](validation/2026-10-07-reconciliation-repair.md) records the precise
  fence, rejected attempt, fresh host artifact, verification, and polling identity limitations.

## Safe real-host security-scenario validation

Status: validation completed on 2026-10-06; operational coverage gate failed.

- Exercised 11 bounded benign fixture groups on the user's already-running stack: short processes,
  burst of 32, exec chain, harmless encoded interpreter, temporary executable, denied unprivileged
  `setuid(0)` attempt, owned-file renames, threads, controlled child SIGTERM, and long/short loopback
  listeners. No malware/exploit, root grant, external target, or real-document mutation was used.
- All fixture lifecycle checks passed (127 Events). Read-only audit verified all 127 local checksums,
  ACK states, API data equivalence, kernel identity/order, and signal 15. API `+00:00`/`Z` timestamp
  normalization caused an initial comparator false failure; the separate audited artifact corrects
  this without rewriting the original report.
- Long listener: opened/closed, one low/score-5 Detection, one low-confidence score-5 Candidate,
  zero linked Incidents. The 0.1-second listener had no network Events, confirming the polling blind
  spot. No malware/privilege/file-behavior rules exist, so these are capture facts, not threat-detection
  passes.
- Observed one reconciliation gap (about 10.46 seconds) with fallback/recovery. A safe deterministic
  reproducer proves the coordinator can compare a snapshot before consuming an already-queued
  FORK and declare a false mismatch. Current host-gap logging lacks the PID/watermark needed to
  conclusively attribute the individual host gap. The defect remained unfixed at that run; no evidence check was
  weakened to obtain a green result.
- Native helper proof: 128-process load, zero reported ring loss, 0.030 seconds CPU, 5256 KiB RSS,
  capability drop and cleanup passed. Fresh API/PostgreSQL suite: 193 passed; agent suite: 193 passed.
  Script Ruff format/check and Git whitespace passed. Production application code was not modified.
- Full findings, evidence IDs, exact delay measurements, commands, and remaining limitations are in
  [the validation report](validation/2026-10-06-safe-host-validation.md).

## Console automatic Overview refresh and local runtime visibility

Status: complete and verified on 2026-10-06.

- Root cause: the console loaded only on mount/manual `r` and displayed a hard-coded polling-only
  warning. Real host diagnosis confirmed `REALTIME_HEALTHY`, zero reported loss, and successful
  `202 Accepted` ingestion; old UI snapshots did not prove collection failure.
- Overview/headline counts now refresh every 5 seconds. Reads never overlap, have a 15-second
  timeout, retain the previous view on failure, and preserve surviving selection/scroll position.
  Detailed evidence tables remain held until explicit `r`/`c`, preventing high-volume incoming
  Events from moving an investigation. Automatic reads retain drill-down filters; `p` pauses or
  resumes database updates while collection and runtime-health checks continue.
- The agent publishes private atomic `agent-runtime.json` status every 2 seconds off the asyncio
  thread, marking graceful shutdown stopped. It contains only PID, timestamp, coordinator state,
  current-session lost counter, and last completed delivery outcome. Status-write failures do not
  interrupt evidence processing. No new Event type, database table, or migration is needed.
- The console verifies a bounded schema, process liveness, and a 15-second freshness limit. Missing,
  invalid, dead-process, or stale status cannot claim healthy realtime. The reader rejects symlinks,
  oversized files, and non-regular files without blocking on a FIFO. This local advisory status is
  not authoritative evidence or an all-endpoint coverage guarantee.
- Real-host console proof used the development repository read-only: Enhanced realtime healthy,
  lost=0, one recent device, timer-driven refresh without pressing `r`, and unchanged selected
  Event during a later automatic tick. Runtime stopped reporting healthy after launcher shutdown.
  Normal monitoring during this proof added legitimate host Events; existing evidence was not
  reset or deleted.
- Full API suite: `193 passed` with dedicated PostgreSQL integration enabled. Agent: `193 passed`.
  Launcher: `95 passed`. API/agent Ruff format/check and strict mypy passed on 57/29 source files.
  `git diff --check` passed. Helper source/capabilities, Event semantics, Detection/Correlation,
  Incident policy, and response behavior were not modified.
- Observed remaining limitation: terminal Ctrl+C can produce the pre-existing
  `realtime_process_shutdown_failed` / `ConnectionResetError` warning because the helper receives
  the terminal signal before the agent finishes graceful socket shutdown. Launcher/API/agent/helper
  exited; no child remained. This patch does not change process-group shutdown behavior.

## Realtime Process Telemetry Foundation

Status: complete and verified on 2026-10-06.

### Delivered behavior

- Added an explicit-consent Enhanced mode for Linux process-leader fork/exec/exit telemetry. The
  Rust/libbpf CO-RE helper is the only privileged component; the Python agent and API remain
  unprivileged. Standard polling remains the default and continues to work without eBPF tooling or
  capabilities.
- Defined canonical realtime identity as `(boot_id, tgid, process_start_boottime_ns)`. Kernel
  boottime is projected through a bounded clock anchor, and lifecycle Event UUIDv5 values are
  deterministic across retry/restart. `process.exec_observed` describes evidence the collector can
  prove; it is not mislabeled as a new process start.
- Added a versioned, canonical, sequenced Unix `SOCK_SEQPACKET` protocol with a 16 KiB payload
  bound, session-scoped cumulative ACKs, strict startup environment, bounded queueing, heartbeat
  health counters, and fail-closed protocol validation.
- The agent writes lifecycle evidence to its private schema-v3 SQLite journal before ACKing the
  helper. Server duplicates are accepted idempotently; local evidence becomes `ACKED` only after
  the API accepts it or confirms it was already present.
- Helper loss, protocol errors, kernel ring loss, storage failure, clock regression, and fallback
  boundaries become bounded `telemetry.coverage_gap` evidence. Reconciliation suppresses invented
  starts/exits while handing off between realtime and baseline-only polling.
- Added promoted PostgreSQL realtime identity fields and Alembic
  `0007_realtime_process_identity`. Retention protects meaningful realtime evidence linked through
  Detection/Correlation/Incident relationships. Coverage gaps do not create a Detection.
- Added `aegisx realtime-check`, `realtime-status`, `realtime-enable`, and `realtime-disable`.
  Enable/disable require explicit consent. Installation uses the fixed
  `/usr/libexec/aegisx/aegisx-ebpf-helper` path, verifies hash/owner/mode/probe, grants exactly
  `CAP_BPF,CAP_PERFMON`, and rolls back failed replacement. Disable removes only the helper,
  receipt, and non-evidence process baseline; Event/journal/PostgreSQL evidence is preserved.

### Verification evidence

- API: `178 passed` with `AEGISX_TEST_POSTGRES_URL` pointed at the dedicated
  `aegisx_realtime_test` PostgreSQL database. This covered promoted identity, idempotent ingestion,
  meaningful correlation, retention protection, coverage-gap non-detection, and transaction
  isolation. Ruff format/check passed; strict mypy passed on 56 source files.
- Agent: `191 passed`, including the fake-helper end-to-end chain from protocol decoding through
  durable local `PENDING`, cumulative ACK, helper-disconnect coverage gap, restart deduplication,
  duplicate backend acceptance, local `ACKED`, and checksum verification. Ruff format/check passed;
  strict mypy passed on 28 source files.
- Launcher: `95 passed` with isolated state. Ruff format/check passed; strict mypy passed on 9
  source files.
- Native helper: Cargo format passed; Clippy passed with warnings denied; Cargo audit scanned 93
  dependencies with no vulnerability report; all 16 Rust tests passed; release build succeeded.
  ELF inspection confirmed three `tp_btf/sched_process_*` programs, bounded maps, `license`, `.BTF`,
  and `.BTF.ext`. Rust/Python protocol golden-vector coverage passed.
- Supported-host proof passed on Fedora kernel `7.1.9-200.fc44.x86_64`, clang 22.1.8, bpftool
  7.6.0, and Rust 1.99.0. The installed root-owned mode-0755 helper had only
  `cap_bpf,cap_perfmon`; both agent and helper had zero effective capabilities after attach. It
  captured the target fork/exec/exit identity and a bounded load of 128 processes with zero ring
  loss, 0.010 seconds helper CPU, about 5.2 MiB RSS, and clean graceful/forced shutdown behavior.
  The proof helper and consent receipt were removed afterward and mode returned to Standard
  polling without deleting evidence.
- Alembic `heads/current`, `upgrade head`, `0007 -> 0006 -> 0007`, Docker Compose config, Podman
  Compose config, `scripts/check-foundation.sh`, and `git diff --check` passed. The single head is
  `0007_realtime_process_identity`.

### Security and scope boundary

- This observes process lifecycle; it does not block, kill, quarantine, isolate, or otherwise
  respond. Incident semantics and promotion policy were not changed. Decision/Response, network
  eBPF, attack packs, AI, web UI, notifications, raw live-tail, and centralized secret-bearing logs
  were not added.
- Realtime process telemetry currently supports little-endian Linux with readable BTF and exact
  capability support. Only `x86_64` was built and proven here; `aarch64` remains unverified and is
  not claimed as a release artifact.
- This is still a source/development install, not a signed portable package or managed systemd
  service. Network/system collection remains polling, kernel/helper failure creates an explicit
  coverage gap, and no monitoring system can claim complete visibility when the kernel or local
  storage cannot deliver evidence.

## Operator signal hygiene

Status: complete and verified.

- Replaced the misleading `ACTIVE / RECENT DEVICES` card with
  `ENROLLED / RECENT / STALE`. Enrollment is configuration state; recent means telemetry within the
  configured 90-second default threshold.
- The Overview security table and 24-hour headline now include only deterministic Detection matches
  with `score_contribution > 0`. Score-zero matches remain unchanged in PostgreSQL and remain
  inspectable in `Detections [4]`; their 24-hour count is shown separately as informational.
- `Needs attention` now requires an active Incident to have at least one linked Candidate,
  Detection, and Event. Active rows missing any of those relationships are counted in a visible data
  quality warning and are not silently treated as actionable security cases.
- Added a pytest session guard that refuses `AEGISX_TEST_POSTGRES_URL` when it targets the exact
  development database `aegisx`. The guard's allow/refuse boundaries are unit-tested.
- No Event, Detection, Candidate, device record, telemetry semantic, risk score, Incident workflow,
  or response behavior was changed. No database migration is required.

Focused verification: 34 console/guard tests passed. A fresh dedicated PostgreSQL database was
migrated through `0006_event_retention_index`; its console integration file passed 2 tests,
including positive-score/informational separation and incomplete-Incident exclusion. Pointing the
test URL at `aegisx` was rejected before collection with exit code 4.

Before cleanup, a new PostgreSQL custom-format backup was validated with `pg_restore --list` and
stored mode `0600` at
`/home/nguyenloc/.local/state/aegisx/backups/aegisx-pre-signal-hygiene-20260924.dump`. A guarded
transaction then deleted only the three previously audited development/test Incident IDs. The two
evidence-less `P/1` rows and the `TEST_ELIGIBLE/1` row had to retain their audited identities and
link counts or the transaction would abort. Post-delete read-only verification found zero of those
Incident IDs and confirmed that the two linked Candidates, two Detections, and two Events from the
test Incident still exist. No Device, Event, Detection, or Candidate was deleted; the development
database now has zero Incident rows.

Final verification on 2026-09-24: the complete API suite ran with all PostgreSQL integration tests
enabled and passed `159` tests; agent passed `84`; launcher passed `67` with isolated state. Ruff
format/check and strict mypy passed for API, agent, and launcher. Docker Compose and Podman Compose
configuration validation, `scripts/check-foundation.sh`, and `git diff --check` passed. The isolated
database was restored to the single `0006_event_retention_index (head)`, showed zero sessions, and
was dropped; the development database was not reset or dropped.

## Operator triage Overview and evidence drill-down

Status: complete, verified, and merged; polling limitations remain explicit.

- Added immutable Overview read models and bounded, redacted SQL projections. Active attention
  means `OPEN`/`INVESTIGATING` workflow, ordered by severity/risk/evidence time/UUID, not malware
  attribution. The inclusive trailing 24-hour Detection summary uses SQL grouping/count/min/max.
- Added exact Incident UUID association drill-down and device UUID/rule ID Detection history,
  independently capped at 200 rows per evidence list. Read-only aggregation preserves evidence.
- Final-review hardening now keeps severity and score in the Detection-group identity, follows a
  selected Detection to its exact safe-field source Event, labels retained scope separately for
  each evidence table, and runs detail reads in cancellable generation-guarded workers. A newer
  selection or refresh supersedes an older read without blocking tab navigation or Quit.
- Overview section titles render displayed rows against total matching rows. The repository still
  performs bounded SQL reads and does not expose Event payloads, metadata, tokens, or command lines.
- Made Overview the default console tab with keys `1`–`6`, Enter drill-down, `c` clear, stable
  UUID-based selection and stale-generation rejection, truthful empty/error states,
  confidence/disposition, and polling warnings. Refresh reloads unfiltered tables.
- Added real PostgreSQL boundary, ordering, isolation, association, redaction, and no-mutation
  checks, plus UI refresh/filter/failure coverage. No migration, promotion policy, or response
  behavior changed. Alembic remains at `0006_event_retention_index`.
- Updated the [operator manual](aegisx-cli-manual.md) and
  [implementation map](implementation-map.md) with the current workflow and limitations.

### Read-only audit of the three existing development Incidents

On 2026-09-22, a PostgreSQL `BEGIN READ ONLY` transaction audited all three rows without deleting,
updating, or attaching evidence:

| Incident | Policy/version | Candidate / Detection / Event links | Provenance finding |
|---|---|---:|---|
| `75a1be00-4460-4a75-ac20-7d533b230aff` | `P` / 1 | 0 / 0 / 0 | Title `T`; synthetic development row with no evidence relationship |
| `ad30a7ae-2d90-4c0e-8857-c1bc9143ae3b` | `P` / 1 | 0 / 0 / 0 | Title `T`; synthetic development row with no evidence relationship |
| `2452dff1-202a-4bba-95d9-fe60fbe4a85c` | `TEST_ELIGIBLE` / 1 | 2 / 2 / 2 | `TEST_STRATEGY`, `TEST_RULE`, and source/type `test`; test provenance |

The third Incident links Candidates `2a7c3f94-61fc-4ee4-a7ee-3ff3e9236402` and
`5d1bcd70-dcba-445c-8ba5-4c64020b5b43`, Detections
`bcfadc79-dd8b-45f6-97e0-929bba290f47` and `ddba9797-00b0-4c39-8cc4-64bf7eb2c9fe`, and Events
`9393febb-c820-4256-bee9-c66990178ec7` and `bf0af23e-7090-461d-92bb-ed1cd836ed01`. It has one
system-created `OPEN` transition. These are test/development artifacts, not proof of attacks on the
host. The two evidence-less `P` rows expose old synthetic data quality debt; this read-only audit did
not repair or remove them.

### Final-review hardening verification

The continuation inspected the interrupted fixer's entire uncommitted diff before accepting it.
Focused console/repository coverage produced `28 passed`; the combined focused console plus
PostgreSQL-console file produced `29 passed, 1 skipped` only while the PostgreSQL URL was absent.
After creating and migrating the dedicated `aegisx_console_test` database, its console integration
file produced `2 passed`, and the complete API suite with PostgreSQL produced `153 passed`.

Full API Ruff format checked 83 files, Ruff check passed, strict mypy reported no issues in 56
source files, `scripts/check-foundation.sh` passed, and `git diff --check` passed. Alembic was restored
to the single `0006_event_retention_index (head)`. The exact dedicated test database had zero active
sessions, was dropped, and enumeration confirmed only the unchanged development database `aegisx`;
the PostgreSQL service and rootless Podman socket started for verification were stopped without
deleting the persistent volume.

### Verification commands and results

Verified at code commit `4655410` on 2026-09-18 and refreshed on 2026-09-22 (Asia/Ho_Chi_Minh).
The final run produced:

| Command | Result |
|---|---|
| `uv run --project apps/api pytest apps/api/tests/console -q` | 19 passed, 9.23s |
| `AEGISX_TEST_POSTGRES_URL=... uv run --project apps/api pytest apps/api/tests/integration -q` | 22 passed, 5.92s; no skips |
| `AEGISX_TEST_POSTGRES_URL=... uv run --project apps/api pytest apps/api/tests -q` | 143 passed, 16.26s; no skips |
| `uv run --project apps/agent pytest apps/agent/tests -q` | 84 passed, 0.54s |
| `AEGISX_AGENT_STATE_DIR=<fresh-test-directory> uv run --project tools/launcher pytest tools/launcher/tests -q` | 67 passed, 0.16s |
| `uv run --project apps/api ruff format --check apps/api/src apps/api/tests` | 83 files already formatted |
| `uv run --project apps/agent ruff format --check apps/agent/src apps/agent/tests` | 31 files already formatted |
| `uv run --project tools/launcher ruff format --check tools/launcher/src tools/launcher/tests` | 11 files already formatted |
| `uv run --project apps/api ruff check apps/api/src apps/api/tests` | All checks passed |
| `uv run --project apps/agent ruff check apps/agent/src apps/agent/tests` | All checks passed |
| `uv run --project tools/launcher ruff check tools/launcher/src tools/launcher/tests` | All checks passed |
| `(cd apps/api && uv run mypy)` | No issues in 56 source files |
| `(cd apps/agent && uv run mypy)` | No issues in 19 source files |
| `(cd tools/launcher && uv run mypy)` | No issues in 7 source files |
| `sh scripts/check-foundation.sh` | Passed |
| `docker compose --env-file .env.example config --quiet` | Exit 0 |
| `podman compose --env-file .env.example config --quiet` | Exit 0 |

The fresh database `aegisx_console_test` was created on 2026-09-18, migrated from empty through all
six revisions, and used for the first complete run (143 API and 22 integration tests). It remained
after the interrupted session and was reused for the final verification above. The password-free
connection shape was `postgresql+asyncpg://...@127.0.0.1:5432/aegisx_console_test`. No development
database was reset or dropped.

The Incident migration round-trip test intentionally ends at `0005_incident_foundation`, so after
the full suite the following commands were run again with `DATABASE_URL` set to that test URL:

```bash
uv run --project apps/api alembic -c apps/api/alembic.ini upgrade head
uv run --project apps/api alembic -c apps/api/alembic.ini current
uv run --project apps/api alembic -c apps/api/alembic.ini heads
```

Both `current` and the single `heads` result were `0006_event_retention_index (head)`.
After test processes exited, `pg_stat_activity` showed zero sessions for `aegisx_console_test`;
the termination query was restricted to that exact database and affected zero sessions.
`DROP DATABASE aegisx_console_test` succeeded. Enumeration of the two named databases then returned
only `aegisx`. Runtime verification used the existing rootless Podman PostgreSQL service; both
Compose providers passed configuration validation, which alone does not prove Docker runtime access.

### Controlled host acceptance

On 2026-09-18 the owner's existing launcher held the singleton lock, so it was left untouched;
`aegisx run` correctly refused. Direct feature console smoke succeeded. A temporary acceptance
harness initially read the UI before its database worker completed; it stopped its listener in
`finally`, was corrected to await the worker, and was rerun after the interrupted session. No
production fix was required and incomplete runs are not counted as acceptance.

On 2026-09-22, current process inspection found no owner launcher or test listener. The existing
PostgreSQL container was stopped and the rootless socket inactive. `aegisx doctor` passed and
`aegisx local-verify` checked 10,956 valid Events. Started the user Podman socket without enabling
persistence, then ran `AEGISX_COMPOSE_COMMAND='podman compose' aegisx run` in this feature worktree.
API readiness passed and the real foreground console rendered Overview. The controlled run used
the normal agent state path and UID 1000.

```bash
ss -ltn '( sport = :49152 )'
python3 -m http.server 49152 --bind 127.0.0.1
python3 -c 'import time; time.sleep(0.1)'
aegisx local-verify
```

The listener served an empty temporary directory. Before starting it, waited 35 seconds and
observed advancing complete network baselines without that endpoint. Listener PID `13266` ran
from `2026-09-21T17:01:09.833879Z` to `17:02:21.373182Z` (over two 30-second collection intervals),
then received SIGINT (Ctrl-C equivalent) and exited 0. Waited another 70 seconds; two later complete
baseline snapshots excluded the endpoint. All following timestamps are UTC, equivalent to
2026-09-22 local time.

| Evidence | Before at 17:00:34 | After at 17:03:31 |
|---|---:|---:|
| Event | 33,467 | 33,686 |
| Detection | 2,222 | 2,223 |
| Candidate | 6 | 6 |
| Incident | 3 | 3 |

Only the targeted listener's rows are attributed to the experiment; aggregate Event counts also
include normal background collection. Device UUID: `f20eb0f5-0e5a-4455-9925-f98069ae7aba`.

- Open Event `96406d7b-2a62-49d4-ab61-8f01b3b562c9`, observed at
  `17:01:36.625995Z`, yielded Detection `abf3b869-70f3-4fb7-b87e-bcbc12e70881`,
  rule `LISTENER_OPENED`, severity `low`, score 5.
- Close Event `55375312-9316-4bc1-8262-c7a34ab87a9e`, observed at
  `17:02:37.224740Z`, created no Detection under the current rules. Exactly one opened and one
  closed Event remained for this endpoint/run; repeated snapshots did not duplicate the Detection.
- Overview showed the device's low/5 listener group with 3 matches (including 2 unrelated earlier
  matches). Live PostgreSQL-backed Textual Enter navigation reached the exact new Detection UUID;
  its source-Event FK was checked against the open Event above. `c` and `r` reloaded successfully.
  Overview counts were 23 active Devices, 1 recent Device, 3 active Incidents, 2 groups and 43
  Detection matches. The actual foreground console also refreshed with `r` and exited with `q`.
- SQL counts plus ordered-ID digests for all four pre-test evidence sets matched afterward,
  proving no pre-existing evidence IDs were deleted. No prune/reset command was run.
- The 0.1-second benign process PID `14321` had zero matching Events after the complete scans.
  This was missed activity, explicitly a polling limitation, not a successful detection.
- The endpoint was absent from final network baselines; `ss` showed no listener on 49152, and an
  unprivileged bind to `127.0.0.1:49152` succeeded after cleanup.
- Final `aegisx local-verify`: `valid=true checked_events=11343 first_bad_sequence=none
  failure_category=none`. `q` restored terminal modes; no launcher/API/agent/console/test-server
  process or port-8000 listener remained, and `launcher.json` was removed. Launcher-owned
  PostgreSQL stopped normally without volume deletion. The user socket was returned to inactive;
  the empty HTTP directory and isolated launcher-test directory were removed.

Polling still misses short-lived processes and suppresses transitions when complete snapshots
cannot be established. The current informational/low rules and low-confidence process/listener
Candidate do not establish malware and have no production Incident-promotion policy. Group detail
is device/rule history, not a 24-hour severity/score-only filter; refresh clears filters. No
external targets, exploit payloads, credential attempts, privilege changes, persistence, firewall changes,
response actions, or blocking were involved. `git diff --check` and the milestone whitespace check
passed. Branch review/integration is handled separately; this task does not push or merge.

## Milestone 0 — Repository Foundation

Status: complete with Docker access limitation documented below.

### Completed work

- Initialized Git on branch `main`.
- Added repository formatting, ignore, environment, pre-commit, and toolchain policies.
- Added API, agent, web, and shared-contract boundaries without later-milestone code.
- Added PostgreSQL 17 Compose configuration with localhost-only binding, health check, 256 MiB limit, persistent volume, and SELinux-compatible read-only initialization mount.
- Added foundation validation, Make targets, README, and initial technical documentation.

### Tests executed

- `git check-ignore -q .env && test -z "$(git check-ignore .env.example)" && git diff --check` — passed.
- `docker compose --env-file .env.example config --quiet` — passed.
- `docker version --format '{{.Server.Version}}'` — client worked; daemon access denied because the current user is not in group `docker`.
- `podman compose --env-file .env.example up -d --wait postgres` — initially failed because SELinux denied the bind mount; passed after adding the `Z` relabel option.
- `podman compose --env-file .env.example exec -T postgres pg_isready -U aegisx -d aegisx` — passed, accepting connections.
- `podman compose --env-file .env.example exec -T postgres psql -U aegisx -d aegisx -v ON_ERROR_STOP=1 -c 'SELECT 1;'` — passed, returned one row.
- `podman compose --env-file .env.example down` — passed; `aegisx_postgres_data` remained present.
- `make CONTAINER_COMPOSE='podman compose' check` — passed; foundation script, whitespace validation, and Compose parsing all returned exit code 0.

### Known limitations

- Docker runtime commands fail for user `nguyenloc` because `/var/run/docker.sock` is owned by `root:docker` and the user is not a member of `docker`. Rootless Podman was used for successful runtime verification.
- Git identity is now configured locally and verified commits are pushed to `origin/main`.
- Application code and production authentication/TLS do not exist in Milestone 0.

### Technical decisions

- Use a modular monolith and exclude Redis until measured realtime scaling requires it.
- Bind development PostgreSQL to loopback only and preserve data across normal shutdown.
- Support both Docker Compose and rootless Podman Compose through an overridable Make variable.
- Keep planned behavior explicitly labeled in documentation.

### Next milestone

Milestone 1 — Backend Foundation: FastAPI configuration and logging, health/readiness, async SQLAlchemy, Alembic, Device and Event models, validated telemetry ingestion, and tests.

## Milestone 1 — Backend Foundation

Status: complete.

### Completed work

- Added the Python 3.12 `uv` project, validated settings, structured logging, FastAPI factory, and liveness endpoint.
- Added async SQLAlchemy infrastructure plus Device and Event models with evidence and correlation fields.
- Added the explicit `0001_device_event` Alembic migration; application code does not use `create_all()`.
- Added database readiness and Linux device registration with one-time opaque tokens; only token digests are persisted.
- Added bearer device authentication and typed batch ingestion for initial process/system events with UUID idempotency.

### Tests executed

- `pytest` model and migration tests — 3 passed.
- Ruff — passed.
- mypy — passed on 13 source files.
- PostgreSQL Alembic `upgrade head`, `downgrade base`, and second `upgrade head` — passed.
- PostgreSQL inspection — confirmed `alembic_version`, `devices`, and `events` tables.
- Full suite after registration work — 9 passed; Ruff and mypy passed on 18 source files.
- Runtime curl smoke — liveness returned `ok`, readiness returned `ready`, registration returned 201, and PostgreSQL contained the registered device.
- Full suite after ingestion work — 12 passed; Ruff and mypy passed on 20 source files.
- Runtime ingestion smoke — first submission returned `accepted=1`, identical retry returned `duplicates=1`, and PostgreSQL contained one event with promoted PID and executable fields.

### Remaining work

Milestone 1 has no remaining definition-of-done work. API container packaging and production transport/authentication hardening remain later cross-cutting work.

### Next milestone

Milestone 2 — Linux Agent Foundation: device identity, API client, ProcessCollector, SystemCollector, normalization, bounded delivery, logging, and tests.

## Detection Requirements Addendum

Status: incorporated into documentation and deferred to dependency-appropriate milestones.

- Added behavior-first detection families, modular pack boundaries, correlation keys, optional ATT&CK metadata, safe validation metrics, and mandatory benign comparison tests.
- No existing architecture or completed API work required rework.
- Detection packs remain intentionally deferred until process/network/file/authentication/Wi-Fi telemetry dependencies exist and Milestones 4-5 are active.
- Milestone 2 remains active; detection backlog work must not interrupt the Linux agent foundation.

## Milestone 2 — Linux Agent Foundation

Status: complete.

### Completed work

- Stable device UUID and API credentials persisted with file mode `0600`.
- Real Linux SystemCollector and bounded ProcessCollector behind collector interfaces.
- API registration/client, event normalization, batching, and `collect-once` CLI.
- Private bounded SQLite outbox with queue-first delivery and offline recovery.
- HTTP error classification, single-event quarantine isolation, structured cycle logs, and bounded periodic backoff.
- Root Make targets for agent sync, tests, lint, typing, and one-shot execution.

### Tests executed

- Agent suite — 9 passed; Ruff and mypy passed on 12 source files.
- Real one-shot run — accepted 81 events in 478 ms without root.
- Pre-alignment PostgreSQL verification — 40 legacy snapshot events then named `process.started`, 40 `process.resource_usage`, and one `system.status` event for the demo device.
- Agent suite after outbox work — 13 passed; Ruff and mypy passed on 13 source files.
- Real offline recovery — API down queued 81 events; API recovery flushed 162 old/new events and left zero queued. PostgreSQL contained 80 lifecycle, 80 resource, and two system events.
- Final agent suite — 22 passed; Ruff formatting/lint and mypy passed on 15 source files.

### Remaining work

Milestone 2 has no remaining definition-of-done work. Packaging a systemd unit remains later hardening work.

### Next milestone

Milestone 3 — Network Telemetry: active connections, listening sockets, process association where available, normalized persistence, and a local-listener demonstration.

## Milestone 3 — Network Telemetry

Status: complete.

### Completed work

- Added bounded psutil NetworkCollector for TCP/UDP listeners and active connections.
- Added typed API schemas plus promoted/indexed local/remote address, port, protocol, state, and PID fields.
- Added and applied Alembic migration `0002_network_fields`.
- Included network telemetry in one-shot and continuous agent collection.

### Tests executed

- Agent suite — 25 passed; Ruff and mypy passed on 16 source files.
- API suite — 13 passed; Ruff and mypy passed on 20 source files.
- PostgreSQL migration reached `0002_network_fields` and exposed all six promoted network columns.
- Pre-alignment local listener demo — Python HTTP server on `127.0.0.1:8765` was observed under the former `network.listener` name with the correct PID and LISTEN state.

### Known limitations

- PID association depends on OS visibility and may be unavailable without additional privileges.
- This milestone collects socket state snapshots; packet capture and DNS telemetry are intentionally excluded.

### Next milestone

Alignment Patch — required before Milestone 4.

## Alignment Patch

Status: complete. Milestone 4 has not begun.

### Completed work

- Persisted a private process baseline keyed by `(PID, create_time)`; the initial scan creates only a baseline and later scans emit `process.started` solely for newly observed identities.
- Renamed socket snapshot evidence to `network.listener_observed` and `network.connection_observed`; no opened/closed transition is claimed.
- Made `telemetry_batch_limit` the authoritative runtime ingestion bound instead of retaining a contradictory schema constant.
- Added FastAPI shutdown disposal for async database engine resources.
- Added an automated PostgreSQL integration test covering real Device registration, authenticated Event ingestion, typed/promoted persistence, and cleanup.
- Retained SQLite tests for fast isolation while adding dialect-level PostgreSQL coverage.

### Verification

- PostgreSQL Alembic upgrade reached head through the asyncpg/PostgreSQL path.
- PostgreSQL Device/Event integration test passed against the healthy Compose service.
- Full test, Ruff, mypy, migration, and integration results are recorded in the completion report for this patch.

### Next milestone

Milestone 4 — Detection Engine. It remains intentionally unstarted until this patch is reviewed.

## Milestone 4 — Detection Engine Foundation

Status: foundation and first rule set implemented; later detection packs are intentionally excluded.

### Completed work

- Added a typed `DetectionRule` protocol, independently testable process/listener rules, duplicate-safe indexed `RuleRegistry`, rule-agnostic `DetectionEngine`, immutable rule/result values, and deterministic clamped scoring.
- Implemented `PROCESS_STARTED` as informational with contribution 0 and `LISTENER_OBSERVED` as low severity with contribution 5.
- Deferred `HIGH_RESOURCE_USAGE` because a single current sample cannot prove sustained abuse.
- Added `Detection` persistence and Alembic `0003_detection_foundation` with Device/source-Event foreign keys, evidence UUIDs, bounded score, reason, severity, and query indexes.
- Extracted telemetry mapping, deduplication, detection evaluation, and atomic persistence into `TelemetryIngestionService`; the FastAPI route no longer owns detection logic.
- Added rule match/non-match/malformed/evidence tests, registry/engine/scoring tests, a benign Python development-listener test, model/migration tests, duplicate-ingestion coverage, and PostgreSQL Event/Detection integration coverage.

### Scope boundary

No correlation, incidents, AI, notifications, UI, ransomware, brute-force, port-scan, persistence, DNS, or Wi-Fi detection was added.

### Verification

- API suite with PostgreSQL integration enabled — 29 passed.
- Agent suite — 25 passed.
- API and agent Ruff format/lint — passed.
- API mypy — passed on 33 source files; agent mypy — passed on 16 source files.
- PostgreSQL Alembic upgrade/current/heads — `0003_detection_foundation (head)`.

## Milestone 5A — Correlation Engine Foundation

Status: implemented as one deterministic, evidence-first Candidate strategy; incident workflow remains unimplemented.

### Completed work

- Added a typed, registry-indexed correlation engine and the `PROCESS_LISTENER_ACTIVITY` strategy over persisted `PROCESS_STARTED` and `LISTENER_OBSERVED` Detections.
- Uses the canonical process identity `(device_id, pid, started_at)`, an inclusive configured window, and an exact-one-eligible-identity rule to reject ambiguous relationships and old PID reuse outside the window.
- Added `CorrelationCandidate` persistence under Alembic `0004_correlation_foundation`, including relational Detection/Event evidence and a globally unique deterministic SHA-256 key.
- Added idempotency: one immutable Candidate per process identity; duplicate retries/repeated listener snapshots do not append evidence or inflate the score.
- Integrated correlation after Event/Detection flush in a nested savepoint. A correlation-only failure rolls back Candidate work, logs the failure, and still commits valid authoritative Event/Detection evidence.
- Kept the behavior neutral: the current pair is low confidence with score 5; it associates a listener snapshot with a recent process identity and does not label it malicious, newly opened, or an Incident.

### Known limitations

- Candidate creation intentionally loses later listener/repeated-snapshot timeline detail until correlation lifecycle semantics are designed.
- There is no Candidate API, background reconciliation after a correlation-only failure, device-risk aggregate, incident conversion, AI, notification, or UI behavior.
- The correlation failure log currently lists every accepted Event ID in its triggering batch, including accepted Events without a Detection.
- The service currently persists a generic hardcoded reason for the first strategy; future strategies need a result-level reason contract. The model relationship test also needs a fresh-session round-trip assertion rather than relying on the current SQLAlchemy identity map.

### Verification

- API suite with PostgreSQL integration enabled — 51 passed, including the real PostgreSQL Candidate flow.
- Agent suite — 25 passed.
- API and agent Ruff format and lint — passed.
- API mypy — passed on 43 source files; agent mypy — passed on 16 source files.
- PostgreSQL Alembic `upgrade head`, `current`, and `heads` — `0004_correlation_foundation (head)`.

## Milestone 5B — Telemetry Fidelity & Operational Hardening

Status: complete and verified.

### Task 1 — Development environment

- Repaired the malformed PostgreSQL `volumes` entry in `compose.yaml` without changing the service's ports, credentials, health check, resource limit, security options, or named-volume lifecycle.
- `docker compose --env-file .env.example config --quiet` passed and the rendered configuration contains both the named PostgreSQL data volume and read-only SELinux-labelled initialization bind mount.
- Docker runtime access remains unavailable to user `nguyenloc`: `/var/run/docker.sock` is owned by `root:docker` and the user is not a member of `docker`.
- Rootless `podman compose --env-file .env.example up -d --wait postgres` reported the service healthy; `pg_isready` accepted connections and `SELECT 1 AS compose_postgres_ok` returned one row.

### Task 2 — Truthful process exits

- Added `process.exited` to schema version 1. It carries the prior incarnation's positive PID and required `started_at`; the Event timestamp records when absence was observed rather than claiming an exact kernel exit time.
- Lifecycle state now stores versioned `(PID, create_time)` records and writes them with private mode `0600`, file/directory synchronization, and atomic replacement. Existing version-1 baselines remain readable.
- Starts and exits require complete consecutive snapshots. Enumeration failure, lookup races/access denial, or missing `create_time` suppress lifecycle transitions and preserve the prior baseline; resource observations from readable records may still be emitted.
- The collector continues scanning identities after the detailed-output cap, preventing `max_processes` from manufacturing exits. PID reuse emits an exit for the old incarnation and a start for the new one.
- Focused verification: process collector `9 passed`; telemetry API `10 passed`; agent/API Ruff checks passed; strict agent mypy passed on 16 source files and API mypy passed on 43 source files.

### Task 3 — Network state transitions

- Retained snapshot-safe listener/connection observed events and added endpoint-presence `network.listener_opened`, `network.listener_closed`, `network.connection_opened`, and `network.connection_closed` events.
- Canonical listener identity is `(protocol, local_ip, local_port)`; connection identity adds `(remote_ip, remote_port)`. IPs are canonicalized. PID and socket state remain attributes because their OS visibility can vary.
- The first complete snapshot establishes a private atomic baseline. Only complete consecutive snapshots generate transitions; repeated snapshots are idempotent, while collection errors or malformed addresses retain the prior baseline.
- Duplicate canonical identities remain observable but cannot generate an opened event with an arbitrary PID; state records the endpoint without process attribution. Observed and transition outputs are separately bounded, and the full identity snapshot is still persisted.
- Open/closed means endpoint presence changed between collector snapshots, not a precise kernel timestamp or proof of a TCP handshake. Missing process `create_time` prevents process-incarnation attribution but not endpoint identity.
- Focused verification: network collector `11 passed`; all four network transition API cases passed; agent/API Ruff checks and strict mypy passed.

### Task 4 — Async outbox boundary

- Added `AsyncOutbox`, which opens SQLite and runs every queue operation through `asyncio.to_thread`; the runner now awaits enqueue, peek, acknowledge, quarantine, counts, and close.
- One async lock serializes the shared SQLite connection. Cancellation waits for an in-flight worker call before releasing the lock, preventing a cancelled coroutine from allowing overlapping connection access.
- The synchronous `Outbox` remains the single owner of schema, sequence ordering, UUID idempotency, bounded eviction, quarantine transactions, and persistence across restarts; no new service or infrastructure was introduced.
- Focused outbox/runner verification passed `10` tests, including real ordering/idempotency/quarantine behavior, worker-thread execution, serialization, and cancellation safety. Ruff and strict mypy passed.

### Task 5 — Correlation operational observability

- Correlation evaluation/persistence semantics remain unchanged. The service now exposes only the selected strategy IDs needed for observability.
- After the authoritative outer commit, ingestion emits one bounded `correlation_outcome` record with strategy IDs, safe device ID, outcome, evidence commit status, and candidate count or exception-class failure category.
- Failure logs set `evidence_committed=true` only after Event/Detection commit succeeds. An outer-commit failure emits no false survival claim.
- Removed accepted Event UUID lists and avoided tokens, command lines, raw telemetry, metadata, exception messages, and payload-bearing stack output.
- Focused verification passed four outcome/failure-boundary cases; API Ruff and strict mypy passed.

### Final verification

- API suite with real PostgreSQL integration enabled: `59 passed`.
- Agent suite: `43 passed`.
- API Ruff format/check: 59 files formatted and lint-clean; strict mypy passed on 43 source files.
- Agent Ruff format/check: 24 files formatted and lint-clean; strict mypy passed on 16 source files.
- Alembic on an isolated PostgreSQL database: upgrade `base -> 0004_correlation_foundation`, current/heads at `0004`, downgrade `0004 -> base`, and second upgrade/current to `0004` all passed. Milestone 5B adds no relational schema and requires no new migration.
- Development PostgreSQL remained healthy and accepted `SELECT 1`; the isolated migration database was dropped after verification.
- `docker compose --env-file .env.example config --quiet`, foundation checks, `git diff --check`, and final scope/status checks passed. Docker daemon runtime remains unavailable to the current non-`docker` user, so runtime health was verified through rootless Podman.
- Incident, AI, UI, notifications, advanced attack detection packs, DNS, Wi-Fi, and packaging/onboarding UX were not started.
- Final self-review added a regression guard that separately caps `process.exited` output without truncating the identity snapshot; excess exits are intentionally omitted rather than replayed later with stale evidence.

### Scope boundary

Incident, AI, UI, notifications, advanced attack detection packs, DNS, Wi-Fi, and packaging/onboarding UX remain unstarted.

## Milestone 6A — Incident Foundation

Status: implemented and unit-verified; PostgreSQL integration tests require `AEGISX_TEST_POSTGRES_URL`.

### Completed work

- Added `Incident` and `IncidentStatusTransition` SQLAlchemy models with full check constraints (status, disposition, severity, risk, version, evidence bounds, closed_at invariant, resolved-disposition invariant).
- Added association tables `incident_correlation_candidates`, `incident_detections`, `incident_events` with cascade deletes; candidate is uniquely attachable to exactly one Incident.
- Added Alembic migration `0005_incident_foundation` (after `0004_correlation_foundation`); no active-group unique index added as per approved spec.
- Added `apps/api/src/aegisx_api/incident/policies.py` — `IncidentDecision` dataclass, abstract `IncidentPromotionPolicy`, and `IncidentPolicyRegistry` with duplicate-guard registration and thread-safe clear.
- Added `apps/api/src/aegisx_api/services/incident.py` — `IncidentService.process_candidate()` implementing the full approved pipeline: confidence/score gate → policy lookup → `evaluate()` → idempotency check → advisory-lock acquisition with 2-second bounded timeout → sliding-window grouping query → attach-to-existing or create-new with audit transition → structured observability.
- Advisory lock key is derived from `grouping_key` SHA-256 → first 8 bytes → signed 64-bit big-endian integer. Collisions only serialize unrelated promotions; all DB filtering uses the full 64-char `grouping_key` string.
- `TelemetryIngestionService` extended: accepts `IncidentService`, calls `process_candidate()` per candidate in its own savepoint. A failure in the Incident savepoint never rolls back the already-committed `CorrelationCandidate`.
- `Device` model updated with `incidents` relationship.
- Added 26 unit tests in `tests/incident/test_incident_service.py` covering: policy registry, no-policy gate, low-confidence gate, low-score gate, never-promote gate, severity computation, hash-to-lock-id determinism and range, collision identity safety.
- Added 2 PostgreSQL integration tests in `tests/integration/test_postgres_incident.py` (skipped without DB): incident creation + in-window attachment + out-of-window new episode; savepoint failure preserves Candidate.

### PROCESS_LISTENER_ACTIVITY status

- No production promotion policy added for `PROCESS_LISTENER_ACTIVITY`.
- The candidate remains low confidence, aggregate score 5, and will NOT automatically create an Incident.

### Scope boundary at 6A acceptance

AI Investigator, UI, notifications, response actions, background reconciliation, packaging, and Milestone 6B+ work had not started when 6A was accepted. The developer bundle documented below was added afterward; AI was subsequently removed from the roadmap.

### Verification

- API suite: 84 passed, 3 skipped (PostgreSQL integration skipped without `AEGISX_TEST_POSTGRES_URL`).
- Agent suite: unchanged, 43 passed.
- API Ruff format/check: clean on 46 source files.
- API mypy strict: clean on 46 source files.
- Alembic: migration `0005_incident_foundation` is the single head.

## One-Command Developer Bundle

Status: implemented and smoke-tested.

### Completed work

- Preserved the rejected external AI/Decision/detection experiment on local branch `rescue/ai-work-20260910`; `main` remains based on the accepted 6A implementation.
- Added the dependency-free `aegisx` launcher package plus one-time `scripts/install-aegisx` editable installation.
- Added repository/environment discovery, safe Compose argv handling, Docker-to-Podman fallback, automatic user `podman.socket` startup, PostgreSQL readiness, dependency sync, Alembic migration, API readiness gating, host-agent startup, child supervision, and ownership-aware cleanup.
- Added private atomic single-instance state with live PID rejection and instance-ID cleanup protection.
- Removed AI Investigator from the active roadmap and current-product documentation. No AI provider dependency or implementation exists on `main`.
- Corrected the launcher's readiness target from the initially tested wrong `/api/v1/health/ready` path to the actual `/health/ready` endpoint using a red/green regression test.
- Removed the stale, empty `action_decisions` table left by the external experiment and restored the development database marker from `0006_decision_foundation` to accepted head `0005_incident_foundation`. A recoverable PostgreSQL custom-format backup is stored at `/home/nguyenloc/.local/state/aegisx/backups/aegisx-pre-0006-cleanup-20260910.dump`.

### Runtime smoke evidence

- Installed executable resolved as `/home/nguyenloc/.local/bin/aegisx`.
- `aegisx --help` and `aegisx doctor` succeeded from `/tmp`.
- Final real launch rejected inaccessible Docker, selected rootless Podman, reached PostgreSQL healthy, migrated to `0005_incident_foundation`, returned HTTP 200 from `/health/ready`, and delivered an agent cycle with 264 accepted events, zero queued, and zero quarantined.
- `Ctrl+C` stopped Uvicorn and the agent, removed launcher ownership state, and preserved the PostgreSQL service that was already running.

### Final verification

- API suite against an isolated real PostgreSQL database: `102 passed`.
- Agent suite: `43 passed`; launcher suite: `39 passed`.
- API, agent, and launcher Ruff format/check passed; strict mypy passed on 46, 16, and 7 source files respectively.
- Alembic `current` and `heads` both reported `0005_incident_foundation (head)` after the suite's PostgreSQL downgrade/upgrade round trip.
- Docker Compose and Podman Compose configuration validation, repository foundation checks, and `git diff --check` passed.
- Fixed a 6A verification defect: the advisory-lock timeout integration test now uses a valid shared device and requires the PostgreSQL `statement_timeout` database error instead of accepting any unrelated exception.
- The isolated verification database was dropped after testing. Final launcher shutdown left no API/agent child process or launcher state file.

### Scope boundary

This bundle does not change telemetry, Detection, CorrelationCandidate, Incident, or scoring semantics. Decision/Policy, response execution, UI, notifications, new detection packs, and production eBPF CO-RE deployment remain separate work.

## Terminal Operator Console

Status: implemented and smoke-tested.

### Completed work

- Recovered only the visual intent of the discarded Textual prototype; removed its Gemini/AI wording, nonexistent `Incident.decisions` dependency, fake incidents, and unsafe unbounded ORM access.
- Added a read-only console repository that returns bounded immutable display records and counts for Devices, Events, Detections, CorrelationCandidates, and Incidents. Device token digests and raw Event payloads are not exposed.
- Added the operator Overview read model: active `OPEN`/`INVESTIGATING` Incidents are ordered by persisted severity, risk, evidence time, and UUID; Detection matches are grouped server-side by device, rule, severity, and score over the inclusive `[now - 24h, now]` window. The read does not select raw Event payloads, token digests, or command-line fields and does not alter stored evidence.
- Added ID-based read-only drill-down for an exact `(device_id, rule_id)` Detection group and an exact Incident UUID. Incident Candidate, Detection, and Event associations are queried separately with server-side ordering and limits rather than eager-loading complete relationship collections.
- Drill-down limits normalize independently to `1..200`; the general dashboard retains its separate maximum of 500. Event evidence exposes only promoted display fields and does not select raw `data` or `metadata` payloads.
- Added a six-tab Textual console that opens on Overview. Keys `1` through `6` select Overview
  and the five stored-evidence domains, `Enter` follows immutable Incident or Detection-group keys,
  `c` reloads the unfiltered snapshot, `r` refreshes manually, and `q` exits.
- Overview prioritizes active Incidents and grouped trailing-24-hour Detection activity ahead of
  lifetime evidence volume. The empty state is the non-verdict copy `No active incidents detected;
  monitoring remains active.`; stored Event, Detection, Candidate, and Incident totals remain
  explicitly labeled as stored evidence in status.
- A failed refresh retains every table from the last successful snapshot and reports `Data stale`
  with that snapshot's timestamp. A first-load failure reports `Data unavailable` without rendering
  zero counts, and bounded UI errors never expose the underlying exception text.
- `aegisx run` now starts API/agent quietly and runs the console in the foreground. `aegisx run --no-ui` preserves raw log mode. Console exit or interruption triggers the existing ownership-aware process cleanup.
- Fixed launcher child-process session handling after a detached TUI left mouse-report escape sequences reaching Bash as bogus commands. Launcher children now remain in the launcher's foreground terminal process group, with a real process-group regression test.

### Runtime smoke evidence

- From `/tmp`, `aegisx run` selected rootless Podman after inaccessible Docker, opened `AegisX — Operator Console`, and loaded current PostgreSQL counts and Device rows.
- Sending `q` returned exit code 0, removed launcher state, and left no API, agent, or console child process.
- After the session fix, an end-to-end `aegisx run` accepted `r`, refreshed to current PostgreSQL counts, then accepted `q`, returned exit code 0, restored Textual terminal modes, and left no API, agent, or console child process.

### Verification

- API suite against isolated PostgreSQL: `105 passed`; agent suite: `43 passed`; launcher suite: `41 passed`.
- API, agent, and launcher Ruff format/check passed; strict mypy passed on 51, 16, and 7 source files respectively.
- Console-focused repository and Textual pilot coverage passed 3 tests, including refresh and secret-safe failure output.
- Operator Overview repository coverage passed `5 tests`, including inclusive time boundaries, deterministic Incident UUID tie-breaking, immutable secret-safe rows, and aggregation of 1,000 stored Detections into one display group without deleting history. Console Ruff and API strict mypy checks passed.
- Console repository coverage passed `7 tests` after ID-based drill-down, including exact immutable-key filtering, deterministic timestamp/UUID ordering, missing-Incident handling, independent 200-row evidence caps, and SQL-level Event payload redaction. Console Ruff format/check and API strict mypy passed.
- Dedicated triage-query verification used the password-free URL class
  `postgresql+asyncpg://<user>:<password>@127.0.0.1:5432/aegisx_console_test`, migrated
  through `0006_event_retention_index (head)`, and passed the new PostgreSQL integration test
  `1 passed`. Without `AEGISX_TEST_POSTGRES_URL`, the same test produced the required explicit
  `1 skipped`; the isolated database was dropped after verification while the development database
  remained present.
- Launcher regression verification passed 42 tests; launcher Ruff and strict mypy remained clean.
- Overview/navigation Textual coverage passed `9 tests`, including exact immutable-key drill-down,
  clear-filter reload, disappeared-evidence retention, non-verdict empty copy, stale snapshot
  retention, and secret-safe initial failure. Console Ruff format/check and API strict mypy passed.
- Compose validation, foundation validation, Alembic current/heads, and whitespace checks passed. The isolated console verification database was removed afterward.

### Scope boundary

This is a local terminal interface, not a web or desktop UI. Cross-machine signed/checksummed release packaging remains the next packaging stage. AI, Decision/Policy, response actions, notifications, and new Incident promotion behavior were not added.

## Telemetry Signal Quality Hardening

Status: implemented and verified on the feature branch.

### Quiet, truthful collection defaults

- `process.resource_usage`, `network.listener_observed`, and
  `network.connection_observed` agent output is disabled by default. Explicit environment settings
  can opt back into these high-volume observations without weakening private baseline comparison.
- The first complete process/network collection establishes baselines without fabricating lifecycle
  transitions. Later `started`/`exited` and `opened`/`closed` Events still require trustworthy
  consecutive snapshots and remain enabled by default.
- A two-cycle real-agent audit using isolated agent state produced only two `system.status`, two
  truthful `process.exited`, and one `network.connection_opened` Event. It produced zero resource or
  network observation Events and zero Detections. The exact audit Device and temporary state were
  removed afterward; existing development evidence was not reset.

### Detection and correlation

- Replaced the default `LISTENER_OBSERVED` rule with `LISTENER_OPENED` over
  `network.listener_opened`. It remains low severity with deterministic contribution 5 and neutral
  wording. Historical and opt-in listener observation Events persist without a default Detection.
- `PROCESS_LISTENER_ACTIVITY` now requires `PROCESS_STARTED` plus `LISTENER_OPENED`. Its inclusive
  time window, process identity, one-Candidate key, low confidence, score calculation, savepoint,
  and persistence semantics are unchanged. Repeated unchanged snapshots cannot create a Candidate.

### Console and development operations

- The Device table separates enrollment from telemetry status. Telemetry is `recent` at the exact
  configured boundary, then `stale`; never-seen and disabled devices are explicit. The default
  threshold is 90 seconds and is bounded from 5 to 86,400 seconds.
- The terminal console permanently warns that polling may miss activity and that AegisX does not
  prevent attacks. Rule matches are explicitly not automatic alerts.
- Added `aegisx dev-reset --yes`. It refuses missing confirmation, non-development or malformed
  environment selection, missing Compose, provider failure, and a concurrent launcher. Successful
  execution removes only Compose PostgreSQL volumes; agent identity/outbox state is preserved. The
  destructive command was not invoked during verification.

### Verification

- API: `109 passed` with all 17 PostgreSQL integration tests enabled on an isolated database.
- Agent: `47 passed`; launcher: `52 passed` with isolated launcher state.
- API, agent, and launcher Ruff format/check passed. Strict mypy passed on 51, 16, and 7 source
  files respectively.
- Alembic isolated PostgreSQL `upgrade head`, `current`, and `heads` reached
  `0005_incident_foundation (head)`. The isolated database was dropped afterward.
- Docker Compose and Podman Compose configuration validation and `git diff --check` passed. A real
  feature-branch `aegisx run` selected Podman, rendered the coverage warning and priority recency
  columns, refreshed on `r`, exited on `q`, restored terminal modes, removed launcher ownership
  state, and left no API/agent/console child. PostgreSQL remained healthy.

### Remaining limitations and scope

- Polling can miss short-lived activity between snapshots. Missing permissions, malformed socket
  data, or process races deliberately suppress transitions instead of guessing.
- PID is not part of canonical socket identity and listener evidence lacks process `create_time`, so
  the current process/listener Candidate remains low confidence.
- Per-listener Candidate timeline detail, background reconciliation, retention, cross-machine signed
  packaging, service installation, Decision/Policy, response execution, notifications, advanced
  detection packs, and web/desktop UI remain unimplemented. AI remains removed from the roadmap.
- No Incident policy was added or changed; the low-confidence score-5 Candidate still does not
  automatically create an Incident.

## Cross-machine Podman compatibility hotfix

Status: implemented after a clean Fedora 44 installation exposed the portability defect.

- Qualified the PostgreSQL image as `docker.io/library/postgres:17-alpine`. Rootless Podman with
  enforced short-name resolution can now pull it non-interactively instead of failing because no
  registry can be selected without a TTY.
- Added a foundation regression check that rejects a return to the ambiguous short image name.
- A separate local `.env` may move `POSTGRES_HOST_PORT` and `DATABASE_URL` together when port 5432
  is already occupied; the existing system PostgreSQL service does not need to be stopped.
- Slow first-time dependency downloads now have a 15-minute setup budget instead of the previous
  fixed five minutes. A setup timeout becomes a bounded launcher failure with a clear diagnostic
  and cleanup rather than leaking a Python `TimeoutExpired` traceback.
- Local regression verification after this change: API `109 passed` with all 17 PostgreSQL tests on
  an isolated migrated database, agent `47 passed`, launcher `53 passed`; Ruff format/check, strict
  mypy, Docker/Podman Compose validation, foundation checks, and whitespace validation passed.
- Remote Fedora verification remains incomplete: PostgreSQL became healthy on
  `127.0.0.1:55432`, but the slow-network launcher retry was stopped when the remote host became
  unavailable and cross-machine testing was deferred.

## Data Retention Foundation

Status: implemented and verified. Development deletion remains intentionally unapproved/unapplied.

- Added immutable retention policy version 1 using server-controlled `Event.ingested_at`: 24 hours
  for opt-in resource/network observations, 7 days for `system.status`, and 30 days for known
  process/network transitions. Unknown event types fail closed and are not automatic targets.
- Added aggregate database/type status and dry-run reports without loading raw payloads or secrets.
- Protected direct Candidate/Incident Event evidence and Detection-mediated source Events. Apply
  deletes only expired standalone Detections and Events, in transactions capped at 1,000 Events.
- Added Alembic `0006_event_retention_index` over `(event_type, ingested_at)`.
- Added `aegisx data-status`, `aegisx prune --dry-run`, and confirmed
  `aegisx prune --apply --yes`. Read-only commands do not take the long-running launcher lock;
  apply does. PostgreSQL is stopped only when the maintenance invocation started it.
- Added [the new-user CLI manual](aegisx-cli-manual.md). Retention remains explicit/manual; no
  local-first storage, scheduled deletion, realtime collector, response, AI, or new UI was added.
- Development read-only proof on 2026-09-12 reported a 307,279,539-byte database with 431,488
  Events, 35,241 Detections, 6 Candidates, 3 Incidents, and 8 protected Events. The fixed-time
  dry-run found 409,309 deletable Events and 33,258 standalone Detections; 2 expired Events were
  protected. No apply command or data deletion was run.
- Full verification: API `127 passed` with all PostgreSQL tests enabled, including forced
  Event-delete failure proving the current Detection/Event batch rolls back atomically; agent
  `47 passed`; launcher `59 passed` with isolated state. API, agent, and launcher Ruff format/check
  and strict mypy passed on 56, 16, and 7 source files. Alembic current/heads and
  `0006 -> 0005 -> 0006` round trip passed. Docker Compose and Podman Compose config validation,
  foundation validation, and `git diff --check` passed.

## Local Telemetry Journal Foundation

Status: implemented and verified on the feature branch.

- Replaced delivery-only endpoint storage with SQLite schema v2 at the existing
  `$AEGISX_AGENT_STATE_DIR/outbox.sqlite3` path. Each normalized Event is committed before network
  delivery with a global sequence, canonical JSON, priority, byte size, SHA-256 checksum, and
  `PENDING` delivery state.
- Server acceptance/duplicate acknowledgement changes the local row to `ACKED`; isolated permanent
  rejection changes it to `QUARANTINED`. Both retain the Event locally. Network failure leaves it
  `PENDING` for ordered idempotent retry.
- Added atomic v0 migration. A failed migration leaves the legacy file untouched and enters
  delivery-only degraded mode: existing valid rows can drain, but new telemetry collection stops so
  the system cannot pretend coverage is complete.
- Added local policy version 1: acknowledged BULK data is retained at least 24 hours, OPERATIONAL 7
  days, and SECURITY 30 days. `PENDING`, `QUARANTINED`, `UNCLASSIFIED`, and not-yet-expired rows are
  not automatic prune targets. Logical quota pressure uses the same eligibility rules and never
  silently evicts protected evidence.
- Added bounded coverage gaps for storage limit, storage write failure, local clock regression, and
  legacy migration failure categories. An atomic private `coverage-gap.json` sidecar preserves a
  bounded warning when SQLite cannot record it directly.
- Added aggregate status, per-row checksum verification, dry-run/apply retention, and top-level
  commands: `aegisx local-data-status`, `aegisx local-verify`,
  `aegisx local-prune --dry-run`, and `aegisx local-prune --apply --yes`. These commands do not need
  Docker, Podman, API, or PostgreSQL.
- Isolated offline two-cycle CLI demo: 4 Events remained `PENDING`, `local-verify` checked 4/4 as
  valid, local dry-run found 0 eligible rows, and the exact temporary state directory was removed.
- This milestone does not implement selective sync, realtime/eBPF collection, local Detection,
  Decision/Policy, Response/blocking, AI, notifications, or a new UI. The checksum detects accidental
  corruption but is unsigned and is not claimed to be tamper-proof.
- Full verification: API `127 passed` against an isolated PostgreSQL database, agent `84 passed`,
  and launcher `67 passed` with isolated state. API/agent/launcher Ruff format and check passed;
  strict mypy passed on 56/19/7 source files. Alembic `current` and `heads` both reached the single
  `0006_event_retention_index (head)`. Docker and Podman Compose config, foundation validation, and
  `git diff --check` passed.
