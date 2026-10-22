# Persistence — reviewed systemd compatibility profiles

Date: 2026-10-22. Status: written amendment and scoped installation/testing
approved in chat (user: "oke" after the explicit compatibility/install request).
Implementation and installed acceptance are not yet complete. This does not
authorize changing distro configuration or reusing a supplied password.

## Intent and scope

Make the planned Persistence collector compatible with a specifically reviewed
Fedora service override without replacing “reject unknown configuration” with
“trust anything installed by the distro”. Success means a trusted loaded unit,
its effective settings and selected live process agree with a fixed profile;
all original installed acceptance checks still pass before enabling capture.

This narrowly amends the systemd-override and crash-dump boundaries of the
[native acquisition design](2026-10-20-persistence-verifier-acquisition-design.md).
Its process identities, fixed roots, privileges, deadlines, no-root-Python rule
and recovery contract remain binding. The [bootstrap amendment](2026-10-15-persistence-bootstrap-amendment-design.md)
and original Event/Detection/Incident semantics remain unchanged. No new attack
pack, Response, AI or UI is included.

Alternatives considered: retain blanket rejection (safe but leaves this host
unsupported); remove/mask distro configuration (unacceptable host-wide change);
or use explicit profiles (selected). No runtime custom-profile/plugin facility.

## Fixed profile selection

Profiles are release-controlled constants, identical in native and Python
validators and tested using shared literal vectors. They are not supplied by
caller JSON, environment, a receipt, an editable runtime allowlist or OS branding.
The native side selects from actual system-manager evidence, not a requested ID.

| Profile ID / version | Exact service DropInPaths | Stop-failure mode |
| --- | --- | --- |
| `systemd-strict-v1` / 1 | Empty | `kill` |
| `fedora-stop-abort-v1` / 1 | Exactly the single path below | `abort` |

The socket always requires its fixed owned fragment and **no drop-ins**. Both
profiles require the exact owned template, its activated hash and the same
effective restrictions below. Template preparation alone cannot prove a fresh
instance; the selected live instance must be checked independently.

The sole reviewed Fedora path is:
`/usr/lib/systemd/system/service.d/10-timeout-abort.conf`.
Expected SHA-256:
`ae6b234f92bc22f1201a7572b59b454c9809f33c80d13f361b9674e1801acc37`.
Its only active directive is `[Service] TimeoutStopFailureMode=abort`.
The observed local manager is systemd `259.9-1.fc44`; that version string alone
does not qualify a host or replace capability/property tests.

Open only this literal path after matching the manager's exact set. Require
no-follow root-controlled non-group/world-writable directory ancestors; a regular
root:root file, exact mode 0644, one link, size at most 4096 bytes and the known
digest. Pin its inode, compare dev/inode/mode/owner/link count/size/mtime/ctime
before and after hashing, and re-resolve the path to confirm the same object.
Do not open arbitrary paths returned by the manager. No raw text is reported.

Extra, duplicate, missing-for-the-selected-profile, aliased, changed, oversized,
unsafe or unreadable entries refuse. No basename matching, arbitrary `.conf`
acceptance, semantic-only parser fallback or automatic hash refresh. A distro
update with different bytes requires a reviewed profile/release update. The mere
presence of this file does not select Fedora when the loaded unit has no drop-ins.

## Effective service settings and bounded termination

The proposed owned template retains its current restrictions and explicitly adds
`TimeoutStartFailureMode=kill`, `TimeoutStopFailureMode=kill`,
`WatchdogSignal=SIGKILL`, `FinalKillSignal=SIGKILL`, `TimeoutAbortSec=1ms`.
The Fedora file may override **only** stop-failure mode to `abort`.
No extra managed drop-in or alteration of the distro file is needed.

The systemd v259 documentation specifies that `abort` uses WatchdogSignal and
the abort timeout, not merely the normal stop settings. Thus trusting the hash
or checking KillSignal alone is insufficient. See
[service timeout semantics](https://github.com/systemd/systemd/blob/v259/man/systemd.service.xml)
and [signal configuration](https://github.com/systemd/systemd/blob/v259/man/systemd.kill.xml).

Require typed, exact system-manager values for the template before activation
where available, and for the actual selected instance while it is live:
(Property names/types use the
[systemd v259 D-Bus contract](https://github.com/systemd/systemd/blob/v259/man/org.freedesktop.systemd1.xml).)

| D-Bus property | Required value |
| --- | --- |
| `Type`, `Restart` | `exec`, `no` |
| `KillMode`, `SendSIGKILL` | `control-group`, true |
| `KillSignal`, `FinalKillSignal`, `WatchdogSignal` | signed integer 9 each |
| `TimeoutStartFailureMode` | `kill` |
| `TimeoutStopFailureMode` | Exact value for selected profile |
| `TimeoutStartUSec`, `RuntimeMaxUSec` | unsigned integer 8,000,000 each |
| `TimeoutStopUSec`, `TimeoutAbortUSec` | unsigned integer 1,000 each |
| `LimitCORE`, `LimitCORESoft` | unsigned integer zero each |

Missing/unsupported properties, wrong types or values, contradictory manager
replies, unbounded/default abort waits and changing live settings refuse. The
verified unit bytes, executable, UID, environment, capability sets and actual
kernel/mount/FD checks remain separately required; this table replaces none of
them. A nonexistent unit is preparation-only, not a successful profile check.

Collector read/scan/total budgets remain 2/5/8 seconds, and native verification
remains 12 seconds. No client pause, extended native timer or additive success
budget is introduced. Systemd cleanup is a backstop, not permission for a late
successful scan. If owned cleanup is not confirmed within existing budgets,
retain recovery protection. Scheduling and uninterruptible kernel stalls are
not claimed to be synchronously bounded by configuration values.

## Prevent raw-memory crash persistence

The current template has LimitCORE=0, but that is not sufficient when core_pattern
pipes to a handler. Linux documents this exception in
[core(5)](https://man7.org/linux/man-pages/man5/core.5.html). Read-only inspection
found such a pipe to systemd-coredump on this host. No crash was induced.

Both native entrypoints must set `PR_SET_DUMPABLE=0` and confirm `PR_GET_DUMPABLE=0`
before policy/source reads or untrusted controls. The scanner inherits this state
across fork and rechecks it before configuration reads; the supervisor verifies
it before its final filter. Changes that could reset the attribute must be
followed by a recheck before sensitive work. Failure aborts without collection.
Keep LimitCORE=0 as defense in depth, not sole evidence. See
[the dumpable attribute](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html).

Allow only the read-only getter in filters that need the recheck. Never allow
post-confinement PR_SET_DUMPABLE, ptrace, target-memory access, new capabilities
or namespace entry. No sysctl, core_pattern or systemd-coredump policy is changed.
The existing verifier inspection capability must still work against non-dumpable
targets on the supported host; SELinux/access refusal remains unsupported, not
a reason to widen rights. Startup guards plus trusted release tests establish
this property; no unsupported external per-PID getter/attestation is invented.

## Evidence, versioning and race behavior

Keep private control-frame version 1 and the same READY/OBSERVE/FINISH sequence;
collector protocol v1 is unchanged. Advance the nested native acquisition report
to **version 2 / verification profile 2**, adding exactly one `unit_policy` record:

- `id`, `version`: one of the fixed policy pairs above.
- `drop_ins`: ordered, duplicate-free applied entries containing literal path,
  SHA-256 and bounded pinned file identity (dev/inode/mode/uid/gid/nlink/size/
  mtime_ns/ctime_ns); empty for strict.
- `effective`: exactly the typed properties in the table above.

The selected UnitRecord's drop-in paths must agree exactly with this record.
Report v1 cannot carry/authorize the Fedora exception; do not silently interpret
old evidence as profile 2. Python validates the exact schema and literal policy,
not only a supplied PASS or policy ID. Native and Python policy parity tests
are mandatory. Do not treat a partial AcquisitionProof as complete acceptance.

Recheck applied paths/effective settings immediately around live acquisition,
inside the unchanged observation budget. Keep the file pin through FINISH and
recheck its content/identity and current pathname then. Refuse a changed profile,
binary, invocation or manager evidence. After owned exit, disappearance of the
unit is expected: use retained lifetime pins and earlier live samples rather
than requiring post-exit live properties. If still loaded, contradictory final
manager data refuses. These are sampled checks, not atomic protection against a
root attacker changing and restoring state between samples.

The eventual full acceptance report/digest binds policy identity, applied-file
hashes, effective settings, current binaries, boot and invocation evidence.
Receipt v2 retains that digest and requires verifier profile 2; it is written
only after all original mandatory tests pass. A v1 receipt or old partial proof
does not consent to/authorize this profile. Unknown or future profiles refuse.

## Failure and installation behavior

Use bounded categories `UNSUPPORTED_UNIT_POLICY`, `UNTRUSTED_UNIT_POLICY_FILE`,
`INCOMPATIBLE_EFFECTIVE_UNIT`, `UNIT_POLICY_CHANGED` and
`NON_DUMPABLE_GUARD_FAILED` respectively for unsupported policy, untrusted file,
incompatible settings, changed evidence and failed dumpability guard.
Neither a preparation check nor matched file hash prints “ready”. A failure
before privileged work changes nothing; after startup retain the existing
confirmed-rejection versus completion-unknown distinction. Never race rollback
under a potentially running native process. No failure deletes evidence or
refunds admission; disable preserves admission/journal/eBPF state.

The distro file is never staged, backed up, masked, removed, repaired or restored
by AegisX. Installation/rollback modifies only exact owned artifacts after
separate host-install consent. Restoring an old owned unit/binary restores its
old receipt and profile semantics; unsupported new host policy may leave that
old release disabled/recovery-required rather than pretending it is compatible.

## Required tests and implementation surface

Before a usable/installed claim, verify:

1. Empty-list strict and exact Fedora positive cases; arbitrary/duplicate/extra
   paths, symlink/hardlink, wrong owner/mode, unreadable/oversized input, content
   change by one byte and malformed effective-property types all refuse.
2. Source/profile inode or path replacement, manager policy/InvocationID changes,
   output mismatch and unconfirmed cleanup preserve the proper recovery state.
3. Strict/Fedora template and selected-instance effective values match, including
   all kill signals and both timeout phases; unsupported property APIs refuse.
4. Owned disposable native fixtures verify dumpable=0 across reductions/fork,
   deny re-enabling it after confinement, and retain legitimate metadata/scan
   access. A harmless owned abort fixture must not produce memory dumps: check
   the actual kernel getter independently before triggering it, and exit without
   abort if that getter is not zero. Assert the owned wait status has no core-dump
   flag. Do not change core_pattern, exercise a dumpable positive-control crash,
   inspect/remove existing dumps or induce an installed-root crash by default.
5. Report-version/profile downgrade, forged policy claims, cross-language vector
   drift, v1 upgrade/receipt identity, failed acceptance and disable/rollback.
6. After explicit host consent, actual installed effective settings, inspection
   of non-dumpable root targets, valid scans and unchanged lifetime/admission gates.
   Rootless fixtures alone do not establish these. Full repository verification
   still applies; if a required proof is unavailable, stop and label it unproven.

Expected code areas: native `verification/{manager,process,mod,filter}.rs`,
`runtime.rs`, `sandbox.rs` and syscall/privilege guards; launcher
`persistence_{installer,transaction,verification}.py`; their existing tests,
profile fixtures and lifecycle documentation. Keep policy validation modular;
do not add generic distro configuration parsing or unrelated refactors.

## Limits and review gate

This proposal qualifies one exact service override, not every Fedora release,
every systemd override or all Linux distributions. Package updates may require
a new reviewed profile. Hardcoding the current file identity/hash alone is not
proof of safe effective behavior. Installed compatibility, SELinux interaction
and acquisition timing remain unmeasured until separately consented tests.

Review/approve this written amendment before the updated implementation plan.
No source implementation, host install or new completion date is authorized by
this document. The full Task 2 acceptance gate and original Tasks 3–6 remain gated.
