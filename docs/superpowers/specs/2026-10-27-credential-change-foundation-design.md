# Credential-change evidence foundation

Status: design approved by the user's subsequent `ok`; implementation plan pending
review. Base main3e665f5. Hook/protocol choices below were engineering proposals
accepted with this spec, not claims of runtime feasibility. No helper was loaded/changed,
capability granted, service restarted or application source edited for this design.

## Intent and boundary

Prove a bounded subset of successful Linux task credential changes, then expose
explainable context signals. A credential transition is not proof of exploitation,
unauthorized privilege escalation, malware or a reason to block a process.

Pipeline: kernel transition → durable local Event → validated ingestion → pure
Detection rule → existing persistence → CLI evidence. Existing Incident6A,
correlation/promotion policies and process lifecycle semantics stay unchanged.
No response, Policy/Decision, allowlist, new UI, syscall-attempt detection or attack
pack expansion. No claim of comprehensive privilege/malware coverage.

## Current evidence and alternatives

The helper reads `real_cred.uid` at fork/exec/exit, filters non-leader tasks, and
uses a fixed320byte lifecycle ABI. Agent `KernelLifecycleRecord` requires pid=tgid;
HELLO v1 requires exactly the three sched hooks. Reading UID at exec cannot prove
a before/after change. Existing UID0 temporary execution is an exec-path signal.

1. Poll credential snapshots: simplest, but misses short transitions and cannot
   reconstruct a direct previous/new kernel credential commit. Not selected.
2. Trace setuid-family syscall entry/exit: useful for attempts/results, but does
   not by itself cover all credential-install paths or equivalent per-task state.
   Not selected for this successful-transition foundation.
3. CO-RE fentry/fexit around `commit_creds`: proposed primary approach. Capture
   bounded prior scalars at entry and installed scalars at return; requires actual
   attachment/verifier/permission proof. More kernel coupling than sched hooks.

CO-RE relocates field layouts; it does not guarantee an internal kernel function
exists, is attachable, or behaves identically on every distro. No automatic kprobe,
audit subsystem or root-service fallback is included. Unsupported means unavailable,
not silent substitution with a weaker event carrying the same name.

## Exact observation semantics

Proposed Event: `process.credentials_changed`, source=`process_ebpf_credentials`.
Subject scope is explicitly `task`, not a claim that every thread in the process
changed credentials. Capture leaders AND non-leader threads in this new collector;
do not remove the existing leader-only lifecycle filter.

Capture a matched entry/return for the SAME task incarnation. On return require
successful result, complete scalar reads and valid timing/identity, then compare
the current task's installed `real_cred` with the saved prior scalar values.
Emit only when at least one tracked field differs. A failed/denied syscall, a
missing entry, a no-op or an incomplete read cannot produce this transition Event.
Never dereference the saved old credential pointer at return: copy values at entry.
No kernel pointer is exported or persisted.

Tracked credential snapshot, both `before` and `after`:

- `ruid`, `euid`, `suid`, `fsuid`, `rgid`, `egid`, `sgid`, `fsgid`: u32 kernel-ID
  values, not account names or UID numbers translated for a container's display.
- `user_namespace_inum`: u32 namespace inode number, scoped to boot/observation.
- `user_namespace_level`: nonnegative bounded integer; level0 denotes the initial
  user namespace on validated kernels. No long-term namespace identity claim from
  an inode number alone, since namespace inode numbers can be reused.

Capability sets, supplementary groups, keyrings and LSM labels are NOT tracked in
this slice. A change only to those fields is outside coverage and must not be called
a no-change to all credentials. Temporary `override_creds` and direct credential
memory corruption bypassing `commit_creds` are outside coverage too.

New Event data, in addition to the existing envelope:

- `pid`=TGID, `boot_id`, `process_start_time_ns`=group-leader start boottime.
- `tid`, `task_start_time_ns`=actual actor task start boottime.
- `kernel_entry_time_ns`, `kernel_event_time_ns`=return-time boottime.
- `subject_scope="task"`, `observed_fields_version=1`, `capture_method="commit_creds_fexit"`.
- Complete `before`/`after` snapshots above. No fabricated executable/argv/username.

IDs must fit their wire/schema bounds; timestamp nanoseconds fit signed PostgreSQL
bigint where promoted. Require task/process starts≤entry≤return. Capture and compare
task and group-leader identity at both endpoints; uncertainty suppresses emission
and reports capture degradation rather than borrowing another process's state.
Exec de-threading and leader exit are explicit validation cases, not assumptions.

Process grouping identity remains `(device, boot_id, TGID, leader_start_ns)`;
task identity adds `(TID, task_start_ns)`. A TID/PID alone is never an association key.
UUIDv5 for the NEW Event uses device external ID, event type, boot ID, both complete
identities, entry+return nanoseconds and the ordered before/after scalar tuples.
Existing lifecycle UUID generation is unchanged. Repeated transitions at distinct
times remain distinct evidence; replay of the same record remains idempotent.

## Capture boundedness and failure behavior

Use a separate fixed-size credential ring/record type and a bounded pending hash
map (proposed max8192 in-flight entries); never reinterpret lifecycle ABI320bytes.
Key entry/return matching by the actual task's identity, not CPU, since a task may
migrate CPUs. Store scalar snapshots/times only. Collision/reentry, update failure,
missing pair, read failure and ring saturation must have bounded counters and
credential-specific coverage loss. No silent LRU eviction or unbounded map growth.
Remove pending entries on return/task exit; maps disappear on helper exit.

An absent entry is not automatically loss: record whether an entry was deliberately
excluded versus failed; initial attach/teardown intervals and counter completeness
must be represented conservatively. No invented exact dropped-event count when the
number of affected transitions is unknown. Never sample away valid transitions
silently to meet performance targets. Local durable-before-ACK and quarantine/retry
behavior remain authoritative.

Credential evidence is independent from process-membership reconciliation: it must
not create/remove a process, change a lifecycle baseline or alter the finite
post-HEALTH process watermark algorithm. Use credential counters independently;
only lifecycle counters/watermarks feed existing process reconciliation.

## Protocol, support and consent gate

Propose AGXR protocol2 for new helper sessions: explicit feature declaration and
credential record type. New agents support v1 unchanged AND v2; old agents refuse
v2 clearly rather than dropping unknown evidence. Upgrade agent/backend before the
helper. Do not loosen v1's strict field/hook validation to sneak in new messages.
Existing Event envelope schema_version1 can add the new discriminated Event type;
the new payload has its own observed-fields version.

V2 must preserve the existing lifecycle counter contract and carry separate
credential support/health/counters. Transport sequence is session-wide and ACK
remains durable/contiguous, while per-component counters distinguish what was
produced/consumed/lost; credential messages do not increment lifecycle counts.
The implementation plan must spell out the v2 HELLO/HEALTH/record byte fixtures,
failure categories and mixed-stream acknowledgement tests before product code.

Credential capture starts disabled and requires explicit opt-in/disclosure on the
updated helper. Credential-disabled sessions use unchanged v1 lifecycle behavior.
Unsupported credential hooks must not stop existing lifecycle capture; skip loading
the optional credential object and report credential coverage unavailable. If the
enabled collector fails at runtime, preserve lifecycle capture when trustworthy,
open a credential-specific gap, mark credential coverage degraded/unavailable, and
require a controlled helper restart to retry. Do not recycle stale pending entries.

CLI status/check must distinguish lifecycle health from credential coverage. Extend
typed coverage gaps with component=`realtime_credentials` and bounded categories
for unsupported/start/permission/capture/loss failures. Generic lifecycle healthy
must never be presented as proof this optional collector is active. Startup default
off is not an unexplained runtime gap; an explicitly requested but unavailable
collector needs a visible reason and explicit unavailable interval.

Keep ordinary-user Python and the existing root-owned helper deployment boundary.
Proposed capability ceiling remains exactly CAP_BPF,CAP_PERFMON; no CAP_SYS_ADMIN,
root Python, sudoers modifications or disabled kernel security. This ceiling is an
acceptance requirement, not a claim that fentry/fexit has been tested here. If the
host requires broader authority, stop and report instead of expanding it.
New helper hash/receipt validation and explicit collection consent must succeed
before activation; no automatic replacement of the currently working helper.

## First rule and benign interpretation

One proposed default rule: `EFFECTIVE_UID_ZERO_TRANSITION`, low severity, score10.
Exact match: complete trusted-shaped new Event, valid identities/timing; both
snapshots in initial user namespace with equal namespace inode; before.euid≠0 and
after.euid=0. Revalidate payload in the pure rule for direct model-call tests.
Reason states the observed values/TID/TGID and explicitly says authorization is
unknown and legitimate privilege tools may cause it. Source is authenticated
telemetry, NOT kernel attestation against a compromised endpoint.

Container/rootless namespace transitions, root already0→0, privilege drops, real
UID-only changes, malformed data and unrelated sources do not match this rule.
They may remain valid raw credential Events. No suppression solely by executable
name/path, `sudo`/`su` label, or parent comm; no false assertion a benign tool name
proves authorization. A legitimate matching transition remains low, never high or
an automatically promoted Incident/block. Evidence references the exact source
Event; score10 is a heuristic contribution, not a probability or proof of attack.

## Persistence, retention and CLI

Reuse Event/Detection models and their existing transaction/idempotency behavior;
credential scalars/TID stay typed in Event.data, existing promoted process identity
columns remain the process grouping keys. No new table or migration is expected.
No new correlation strategy or Incident promotion policy. Correlation/Incident
failures remain savepoint-isolated from authoritative Event/Detection evidence.

Classify the new Event as local SECURITY evidence and add explicit server retention
under the existing30day security-transition tier (version policy deliberately);
protect Candidate/Incident references under existing rules. Do not alter historical
policies or silently delete new evidence under unknown-type handling. Local pruning
still requires the existing acknowledged/age/protection gates.

CLI list/show/filter must expose task scope, before/after, namespace and evidence
IDs without requiring raw SQL. Output bounded/sanitized; no tokens/kernel addresses.
Do not introduce UI, notification or automatic root-transition aggregation.

## Expected code/document boundaries (not an implementation plan)

- Helper: separate credential BPF object/header, build.rs, bpf.rs/probe.rs,
  main.rs/protocol.rs/session.rs, protocol golden fixtures and security support proof.
- Agent: separate credential record type; protocol/source/coordinator routing,
  normalization, runtime status and coverage contract; no lifecycle membership rewrite.
- API: schemas/event.py, ingestion field mapping as needed, new pure rule/registry,
  retention policy and operator list/detail projections.
- Launcher: consent/support checks, deployment receipt handling and safe CLI coverage
  status; preserve stop→consent update→start safety lock.
- Docs: event model, agent, CLI manual, detection coverage, implementation map,
  progress and measured validation report. Do not update these to claim implemented
  until code and end-to-end verification exist.

## Required verification

1. Hook entry/return scalar correctness, failed/no-op suppression, bounded-map
   exhaustion and cleanup, thread/leader separation, PID/TID reuse and exec de-threading.
2. Protocol1 compatibility, strict protocol2 validation/golden ABI, interleaved
   lifecycle/credential messages, independent counters, contiguous durable ACK,
   retry/replay UUID stability, local offline/quarantine/restart behavior.
3. Rule match/nonmatch/malformed inputs, boundaries and scores/severity/source
   Event references; benign legitimate transition never high/automatic Incident.
4. Namespace-root mappings versus host effective-ID0, UID drop/regain, no-op and
   capability-only changes outside the tracked-field contract. No invented success
   from a denied setuid attempt. Cases requiring actual credential gain run only
   in a disposable authorized VM, not the user's daily machine.
5. PostgreSQL ingestion/replay/detection links, transaction failure isolation,
   operator CLI before/after evidence, retention protection and unknown types.
6. Native helper load with only the approved two capabilities, optional unsupported
   hook leaving lifecycle working, ring stress/gap reporting, CPU/memory measurements,
   separate lifecycle and credential status. Synthetic kernel records alone are
   insufficient to approve a claim of real credential transition capture.
7. Full API/PostgreSQL, agent, launcher, Rust/helper tests, Ruff/strict mypy,
   migration/Compose checks; old known Alembic name drift reported separately.
8. Supported-host tests plus a second supported distro/kernel before multi-distro
   credential coverage is advertised. CO-RE alone is not acceptance evidence.

## Open gates and explicit limitations

- No fentry/fexit verifier/attach/privilege proof performed in this design phase.
  Actual kernel/BTF/LSM behavior may make the candidate unsupported. Required
  fields missing means unavailable, never substituting0/initial namespace values.
- Before implementation: approve new event semantics, all-thread task attribution,
  protocol2/component-specific coverage and explicit opt-in within the same cap ceiling.
- Before release: demonstrate benign and controlled suspicious cases in the VM,
  false positives/misses and end-to-end latency. No universal malware certification.
- Batching remains unchanged: earlier backend delivery reached about29seconds.
  This milestone cannot claim immediate prevention or close that separate latency gate.

## Primary-source basis

Reviewed2026-10-27. These motivate the candidate, not a tested portability claim:

- Linux v6.12 `kernel/cred.c`: copy/commit and successful credential replacement:
  https://github.com/torvalds/linux/blob/v6.12/kernel/cred.c
- Linux v6.12 `include/linux/cred.h`: per-task real/effective/saved/filesystem
  identity fields and user-namespace association:
  https://github.com/torvalds/linux/blob/v6.12/include/linux/cred.h
- Kernel credential model: https://docs.kernel.org/security/credentials.html
- CO-RE/loading/attachment: https://docs.kernel.org/bpf/libbpf/libbpf_overview.html
