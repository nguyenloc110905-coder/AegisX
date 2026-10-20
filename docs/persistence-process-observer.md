# Persistence process observation — development component

Date: 2026-10-20. Branch: `feature/persistence-process-observer`.
Base: `3662286` on `feature/persistence-sandbox-verifier`.

This branch only acquires read-only process metadata for the existing process
validator. It does not install or enable Persistence, select a trusted service,
return an acceptance digest, add rules or change evidence/workflow semantics.

## Acquisition contract

`tools/launcher/src/aegisx_launcher/persistence_process_observer.py` exposes
`capture_process_evidence(pid, expected_start_ticks, expected_cgroup, deadline)`.
It returns two `KernelSample` values in a `ProcessEvidence`; callers must still
apply the separate process profile and all remaining sandbox checks.

The process must already have been selected by trusted orchestration. This reader
cannot prove that a supplied PID/cgroup belongs to the installed helper executable.

1. Refuse root, inconsistent real/effective/saved UID/GID, unsupported Linux/ABI,
   missing pidfd support, invalid selection or an expired/unbounded time budget.
2. Open a pidfd and check liveness throughout. A zombie/exit/readiness event means
   failure. Never fall back to PID-only observation or signal/kill the target.
3. Pin real `/proc` and process directories. Verify procfs with `fstatfs`, not just
   a directory name. Compare the pidfd's kernel-reported PID in this procfs view
   before opening its numeric directory, and again before returning evidence.
4. Check expected PID/start ticks, parent coherence and exact cgroup-v2 membership.
   Read only `stat`, `status`, `cgroup`, four fixed namespace links, FD inventory,
   FD 3 target text and FD 3 fdinfo. No argv, environment, memory or config contents.
5. Pin user/PID/mount/network namespace handles, verify nsfs, and compare their
   inodes with subsequent kernel link values. These handles are held until both
   observations finish; never enter a namespace.
6. Enumerate descriptors before/after reading their metadata. The post-handoff
   profile requires exactly FD 3; refuse extra/missing entries instead of omitting
   them. Read its link text only, never follow/open the target.
7. Recheck identities/namespaces/liveness, return both samples, then close every
   observer-owned handle on success, refusal or interruption.

Each regular metadata read is at most 65,536 bytes plus one overflow-detection
byte. Inventory stops as soon as an unexpected descriptor appears. Diagnostics
use fixed messages; raw OS errors and process text are not logged or persisted.
The observer adds no privilege and does not invoke sudo or a shell.

## Timing, permission and evidence limits

The supplied monotonic deadline must be within two seconds. Checks run around
operations and reject a result that arrives late. **This is not hard cancellation
of an individual blocked kernel syscall.** Future installed orchestration must
also own an outer worker with enforced timeout/cleanup. The child
[observation-worker branch](persistence-observation-worker.md) now implements
that ordinary-user wrapper, with explicit startup/scheduling/cleanup limits.
The direct reader itself remains cooperative. This component does not
extend the native helper's approved deadline or guarantee capture fits every host.

Ordinary-user access to another UID's namespace/FD metadata can be denied. That
is refusal, not an empty successful sample. **Do not run editable Python as root
to bypass it.** Authorized privileged metadata acquisition is still missing; this
reader is not yet a usable observer for the installed privileged helper.

Two samples do not establish atomic or continuous observations. Pinning prevents
PID/namespace-object reuse from silently blessing a different object during the
read; it does not prove that no FD, capability or other state changed and changed
back between observations. A root attacker remains outside the integrity claim.
Returned samples do not keep the process pinned after this function returns;
future acceptance orchestration must retain its own live-identity handles across
the complete proof, rather than treat stored samples as current attestation.

The supported FFI ABI is Linux x86_64 with 64-bit C long/pointers and the expected
statfs layout; incompatible interpreters fail before native metadata calls.

## Tests and review

Success tests spawn an ordinary owned child that keeps one socket FD and waits
for the test's byte. They read actual kernel metadata; no host config changes,
privilege escalation or malware. Failure tests cover process exit mid-read, wrong
incarnation/group, fake procfs, oversized reads, permission denial, namespace
replacement, expired budgets, missing pidfd support, set-ID/saved-ID execution,
ABI refusal and handle cleanup on interruption.

Independent review found an incomplete privilege guard (GID/saved IDs), reproduced
without changing real privileges. Added refusal tests observed RED, then GREEN
after repair. The earlier oversized-integer deadline diagnostic at checkpoint
`d36dab0` is fixed in the observation-worker child branch by checking the bounded
numeric range before conversion (regression RED→GREEN). Normal callers pass a
finite `monotonic() + small_float` value; this component has no public CLI.

Fresh checks: full launcher **273 passed**, including **30 observer tests**;
Ruff format/check and strict mypy (14 source files) passed. To reproduce the
focused development tests from this branch's checkout, without root or services:

```bash
uv run --project tools/launcher pytest tools/launcher/tests/test_persistence_process_observer.py -q
```

## Still required before installed acceptance

Trusted unit/executable selection and authorized access to privileged metadata;
full mount/filesystem and syscall-filter proof; peer authentication; admission
persistence/source freshness; outer-worker and service cleanup deadlines; and
consented installed upgrade/disable/rollback acceptance. Tasks 3–6 remain gated.

References: [pidfd liveness semantics](https://man7.org/linux/man-pages/man2/pidfd_open.2.html),
[filesystem type checks](https://man7.org/linux/man-pages/man2/statfs.2.html), and
[kernel pidfd fdinfo PID translation](https://github.com/torvalds/linux/blob/master/fs/pidfs.c).
