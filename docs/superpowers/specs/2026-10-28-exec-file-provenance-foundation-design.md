# Exec File Provenance Foundation

Date: 2026-10-28. Status: approved design; bounded foundation verified on feature
branch2026-11-03, not daily-host activation. See
`docs/validation/2026-11-03-provenance-installer-acceptance.md`.
Repository baseline: `79ec2de`. This document does not authorize installation,
helper replacement, privilege changes, new detection rules, or response actions.
Fresh read-only builder check: no material unanswered planning questions found.
This is design review, not native runtime verification. The user approved the
document with "ok l;àm đi" after its review handoff.

Revision R2, 2026-10-29: the user delegated the preferred repair of the Btrfs
native gate. Separate kernel-object context from userspace identity as defined
below; do not add filesystem-private traversal, privileges or a trust verdict.
Historical R1 native failure remains in the validation report, not erased.

## 1. Purpose and chosen approach

Record bounded file-object metadata at successful kernel exec observation, rather
than resolving a pathname later. Attach it to the existing
`process.exec_observed` Event. Preserve existing path, process identity, UUID,
delivery, retention, detection, and Incident semantics.

The current `executable` is the filename reported by the exec hook. It is not a
content identity or proof of which script, interpreter, or library was loaded.
Keep that field unchanged. Introduce a separately named `exec_file_provenance`
object; here, provenance means observation of a kernel file object, not a full
origin chain, trusted publisher, cryptographic attestation, or malware verdict.

Alternatives rejected for this foundation:

- Later `/proc/<pid>/exe` lookup: races with exit, another exec, and PID reuse;
  cannot attest to the historical exec event.
- Separate enrichment Event: adds ordering, joining, and evidence-volume costs.
- Hashing executable content in the helper: unnecessary cost and privilege /
  filesystem exposure for this bounded identity foundation.

## 2. Evidence contract

Capture from `linux_binprm.file` at the existing successful
`tp_btf/sched_process_exec` hook. Read its inode and superblock using checked
CO-RE reads. Never dereference arbitrary userspace paths or inspect file content.

The successful exec hook follows interpreter rewriting in Linux v6.8. Therefore
the observation is explicitly scoped to **final_bprm_file**. A shebang script may
produce the interpreter's file identity, not the script's identity. The original
script, ELF dynamic loader, shared libraries, and full execution chain are not
claimed by this field. These semantics must also pass native supported-kernel
fixtures before activation; one source version is not universal compatibility.

New captured Event data uses metadata schema version 2 (Event schema stays 1):

| Field | Contract |
| --- | --- |
| `version` | Literal integer `2` for new capture; legacy v1 ingestion retained separately |
| `state` | `available`, `unknown`, or `unavailable` |
| `capture_method` | Literal `sched_process_exec_bprm_file` |
| `scope` | Literal `final_bprm_file` |
| `identity_scope` | Literal `kernel_inode_superblock`, required in all v2 states |
| `reason` | `none`, `read_failure`, `missing_file`, or `feature_unavailable` |
| `dev_major`, `dev_minor` | Required only when available; unsigned 12 / 20 bits |
| `inode` | Required only when available; unsigned 64 bits |
| `file_type` | Required only when available; inode mode's file-type bits only |
| `link_count` | Required only when available; unsigned 32 bits |
| `filesystem_magic` | Required only when available; unsigned 64 bits from `i_sb.s_magic` |

Available requires all scalar reads to succeed and `reason=none`. Unknown uses
`read_failure` or `missing_file`; unavailable uses `feature_unavailable`. Neither
state carries file scalars. Legacy / feature-disabled Events omit the entire
object. Absence is not equivalent to a successfully captured object with zeros.
Reject unknown keys, booleans masquerading as integers, out-of-range numbers,
inconsistent state/reason combinations, and missing required scalars.

Use kernel major/minor decomposition, not raw `dev_t` equality with userspace
`st_dev`. The device fields describe `i_sb.s_dev`, inode describes `i_ino`, and
filesystem_magic describes `i_sb.s_magic`. These are checked kernel scalars, NOT
a portable userspace `(st_dev, st_ino)` identity. Available means all reads
succeeded, not that the object is uniquely identifiable, benign or trusted.
In particular Btrfs subvolumes can expose another device through getattr/fstat,
and identical kernel superblock/inode tuples need not distinguish subvolumes.
Do not join, suppress or select a response target from this tuple.
Device and inode numbers are reusable; even device ID + boot ID + filesystem
device + inode is an observation key, not a permanent global file identity.
Mount namespaces, overlay filesystems, remounts, and mutable link counts limit
comparisons. Reads are not an atomic snapshot of all mutable inode metadata.

Legacy metadata v1 remains accepted by the API exactly as before, without either
new field. New native decoder/collector emits only v2; old prototype enriched-v1
records are rejected, while the original 320-byte ABI stays supported. Never add
v2 scope to a stored/replayed v1 payload, infer a filesystem, or rescore history.
CLI must label v1 identity scope as unspecified, not infer userspace identity.

Native test oracles are filesystem-aware, not a weakened equality check:
before fixture exec, retain the known executable/interpreter FD, read its fdinfo
mount ID and the matching entry in the same process's mountinfo. For controlled
Btrfs and ext4 fixtures, mountinfo major/minor independently supplies the kernel
superblock device; fstatfs supplies filesystem magic, and retained fstat supplies
the fixture's inode/type/link count. Assert every expected scalar and unchanged
legacy filename. Also retain/report fstat device separately; Btrfs discrepancy
is expected evidence, not a conversion to kernel identity. Missing/ambiguous
mount entries fail the test. No filesystem type causes an assertion to be skipped.
This fixture-only pre-exec `/proc` oracle is not a production enrichment path.
It does not establish generic overlay/container/mount-race correspondence: an
unvalidated filesystem needs its own mapping proof, not a portable identity claim.

`link_count=0` means a zero link count was observed. It does not by itself prove
malware, memfd use, a malicious deletion, or a particular origin. FD-looking
filenames do not prove fileless execution. No automatic allowlisting, score
reduction, or high-risk classification follows from any of these fields.

## 3. Native capture and compatibility boundary

Keep the original lifecycle BPF object and its 320-byte ABI available unchanged.
Build a separate enriched lifecycle object. Select exactly one lifecycle object
before attachment; do not attach duplicate fork/exec/exit hooks. An unsupported
optional field or enriched-object load failure falls back to the legacy object
before attachment, with explicit provenance-unavailable status.

The enriched ABI is fixed at 384 bytes: the existing 320-byte prefix plus a
64-byte extension. Extension layout, native endian, offsets relative to 320:
version u32 at 0; state u32 at 4; reason u32 at 8; device major u32 at 12;
device minor u32 at 16; file type u32 at 20; inode u64 at 24; link count u64 at
32 (validated to u32 range); filesystem magic u64 at40; reserved zero bytes48..63.
EXEC carries version2; unknown/unavailable magic and all other scalars are zero;
FORK/EXIT extensions are all zero. Enum mappings and exact golden vectors must
be frozen in the implementation plan before coding. A scalar read failure yields
a valid EXEC with unknown metadata, not a fabricated identity or dropped exec.

Malformed ABI/frame data still fails closed under existing transport rules;
this design does not salvage an untrusted malformed frame as authoritative
evidence. Missing metadata is an expected represented condition, not a malformed
frame. Existing missing/empty filename handling remains unchanged: this feature
does not fabricate a legacy-valid executable name for unsupported exec variants.

Propose AGXR protocol **v3 only when provenance is explicitly requested**.
Strict v1/v2 clients cannot accept new fields, so their payloads and golden
vectors stay unchanged. v3 keeps current session, sequence, ACK, shutdown, and
frame-size limits. Each EXEC contains one provenance object. No extra per-exec
packet or independent evidence queue is introduced.

v3 HELLO/HEALTH contain provenance startup/coverage status. Existing credential
objects remain unchanged when requested; when credentials are not requested,
the v3 credential section is null. Provenance does not imply credential consent.
Expected version is fixed by launch configuration; no mixed-version session or
silent mid-session downgrade is allowed.

Coverage reports selected capture mode, bounded reason category, and monotonic
attempted/available/unknown EXEC counters. For enriched capture, attempted equals
available plus unknown; unavailable legacy fallback reports no metadata attempts.
Existing lifecycle drop/gap counters remain authoritative for transport loss.
Healthy lifecycle delivery is not proof that metadata is available. Runtime
status uses a new schema version when reporting provenance; old schemas are not
silently reinterpreted as provenance support.

## 4. Security, consent, and deployment

Default off: proposed agent setting `AEGISX_EXEC_PROVENANCE=false`. The helper
receives an explicitly allowlisted `AEGISX_EBPF_EXEC_PROVENANCE=1` only after
consent validation. Add an independent, root-owned, helper-hash-bound consent
receipt with feature `exec_file_provenance`. Credential consent stays independent.
Enabling either feature must not silently renew the other feature's receipt.

The capability ceiling remains exactly CAP_BPF and CAP_PERFMON. No additional
root agent, CAP_SYS_ADMIN, CAP_SYS_PTRACE, filesystem bypass, sudoers change,
content reads, arguments, environment, kernel addresses, or raw telemetry logs.
Retain existing attach-time capability dropping and sandbox restrictions.

Proposed CLI surface: `provenance-check`, `provenance-status`,
`provenance-enable`, `provenance-disable`. Check/status are read-only. Enable
requires explicit informed consent and the existing controlled installation /
rollback pattern. Stop/lock/install/prove/start ordering must preserve lifecycle
and credential state on failure. Never replace a running daily-host helper as a
side effect of preparing this design or performing VM acceptance.

Rollout is server-first: update and verify API persistence, then agent/launcher,
then explicitly install/enable the helper feature. An HTTP success from an older
API is insufficient because an unknown field may be discarded. Initial support
proof is a controlled VM round trip that reads back the exact nested metadata.
No new backend negotiation endpoint is included here. Consequently automated
end-to-end compatibility negotiation is deferred: CLI consent/native readiness
must never claim backend persistence compatibility. Deployments without a verified
matching API remain unverified, not end-to-end healthy.

## 5. Persistence, failure, and service boundaries

Agent normalization adds the nested object to the existing Event payload, before
the durable local journal write and ACK. Preserve the current Event UUID inputs;
metadata is not a UUID input. No extra lifecycle membership changes, correlation
keys, Event types, Detection matches, or Incident transitions are introduced.

Native metadata read failures preserve valid lifecycle evidence as unknown.
Persistence/delivery failures retain existing retry/quarantine/coverage behavior;
they must not acknowledge an uncommitted Event. Existing first-write-wins Event
idempotency remains: replay cannot silently replace metadata, enrich old Events,
or rerun detection with changed evidence.

API validation permits this object only on `process.exec_observed` from
`process_ebpf`, with complete existing kernel identity. Legacy Events remain
valid. Persist inside existing Event JSON; no new table or Alembic migration is
expected, and head remains 0008. Never promote unsigned inode values into a
signed bigint column or use SQLite scalar coercion to validate them. Canonical
journal integrity includes the nested object; existing SECURITY retention stays.

CLI inspection may show these bounded fields and their uncertainty. Do not change
`fd-summary` grouping or underlying rules in this foundation. A later rules
proposal can use the evidence after native acceptance; grouping is not detection
accuracy and inode identity alone is not a benign verdict.

Expected implementation boundaries: lifecycle BPF/ABI and Rust decoder;
helper protocol/security; agent protocol/types/normalization/runtime status and
install receipts; API Event schema; launcher consent/status commands; focused
tests, CLI manual, event model, implementation map, and progress documentation.
Correlation, Incident, Decision, and Response services should not need changes.

## 6. Acceptance tests and release gates

Required before claiming the foundation implemented:

- Native owned-VM fixtures on the supported Fedora/Btrfs and Ubuntu/ext4 kernels: ordinary
  ELF, repeated exec, FD exec/execveat, fast exit, PID reuse, symlink/hardlink,
  shebang and explicit interpreter, and an unlinked harmless ELF held by FD.
  Compare every scalar to the independent pre-exec oracle above; report userspace
  fstat device separately, without treating it as kernel identity. Distinguish
  script identity from interpreter identity. Failed exec must not produce a
  successful exec observation. Empty-filename limitations must be reported.
- Unknown/missing/read-failure paths preserve valid exec evidence; unsupported
  BTF/fields/load choose legacy before attach without duplicate lifecycle events.
  Exercise fallback with and without separately requested credentials.
- ABI exact lengths, enum/state/reserved validation, u64 boundaries, malformed
  frames, v1/v2 unchanged vectors, v3 interleaving with credentials and HEALTH,
  sequence/ACK limits, offline retry/replay, journal integrity and idempotency.
- Strict API and real PostgreSQL / SQLite round trips: available, unknown,
  unavailable, legacy absence, invalid types, forbidden source/event, complete
  identity, maximum unsigned inode, and duplicate payload mismatch behavior.
- All four credential/provenance opt-in combinations; invalid/stale receipts,
  helper hash mismatch, enable/disable rollback, read-only checks, exact caps,
  secret-free diagnostics and distinction between consent and live coverage.
- Saturation / bounded ring and journal pressure: losses remain visible;
  no zero-fill success or false complete-coverage report. Measure overhead and
  record actual fixture results; make no unmeasured throughput guarantee.
- API/agent/launcher tests, Rust/BPF build and tests, Ruff, strict mypy, Alembic
  compatibility checks and Compose validation appropriate to touched components.

Use harmless owned fixtures only, not real malware, exploits, or host privilege
escalation. Native acceptance does not authorize enabling on the daily host.

## 7. Known limitations and approval gates

This is a bounded observation improvement, not a new attack detection pack.
No original-script provenance, hashes, package ownership, mount identity,
container attribution, reputation, trusted-file suppression, blocking, response,
AI, notifications, or UI. No historical backfill. Existing FD findings can remain
noisy until a separately reviewed rules change is justified by actual evidence.

Kernel layout portability is not semantic proof. If native testing contradicts
the stated final-file meaning, requires another privileged hook/capability, or
cannot preserve legacy lifecycle fallback, stop and revise this design before
implementation continues. Protocol v3, the independent consent gate, and the
non-atomic metadata limitations require approval of this document first.

## Primary references

- [Linux v6.8 exec implementation](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/refs/tags/v6.8/fs/exec.c): successful hook placement and interpreter-file rewriting.
- [Linux v6.8 binary execution structures](https://github.com/torvalds/linux/blob/v6.8/include/linux/binfmts.h): distinct filename, interpreter and file fields.
- [Linux device-number helpers](https://github.com/torvalds/linux/blob/v6.8/include/linux/kdev_t.h): kernel major/minor decomposition versus encoded device numbers.
- [libbpf CO-RE overview](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html): BTF relocation basis, not a substitute for runtime acceptance.
- [Kernel mountinfo implementation](https://github.com/torvalds/linux/blob/v6.8/fs/proc_namespace.c): mountinfo device derives from the mount superblock.
- [Btrfs getattr implementation](https://linux.googlesource.com/linux/kernel/git/torvalds/linux/+/94426e4201fbb1c5ea4a697eb62a8b7cd7dfccbf/fs/btrfs/inode.c): filesystem-specific userspace stat device.
