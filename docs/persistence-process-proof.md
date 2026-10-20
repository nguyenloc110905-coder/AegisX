# Persistence process-boundary validation

Date: 2026-10-20. Branch: `feature/persistence-sandbox-verifier`.
Base: `bbdb88e` on `feature/persistence-evidence`.

This is one narrowly scoped component of Task 2, not complete installed sandbox
acceptance. The branch adds a pure validator and its tests/documentation. It does
not install, enable, query or modify a host service, and adds no CLI command/rule.

## What it checks

`tools/launcher/src/aegisx_launcher/persistence_process_proof.py` evaluates two
observations of each post-handoff process: the scanner and its supervisor. All
inputs must come from a future trusted observer, not the helper's telemetry JSON.

| Dimension | Required evidence |
| --- | --- |
| Incarnation | Stable PID, parent PID and process start ticks across observations; reject dead/malformed states. |
| Ownership | All four UIDs are zero; one thread; status PID/parent agrees with stat. |
| Capabilities | Scanner effective/permitted/bounding exactly DAC_READ_SEARCH (mask 4); supervisor exactly zero. Inheritable/ambient zero for both. |
| Confinement mode | NoNewPrivs 1 and seccomp mode 2 for both. This does **not** prove which syscalls a filter denies. |
| Membership | Both observations match the exact expected cgroup-v2 Persistence service instance, not merely a shared PID. |
| Relationship | Scanner is the supervisor's direct child, starts no earlier and is PID 1 in its inner PID namespace. |
| Namespaces | Both retain the observer's user namespace; share new mount/network namespaces distinct from the observer. Supervisor retains outer PID namespace; scanner has a different inner PID namespace. |
| Scanner descriptors | Exactly FD 3, a socket whose target inode matches fdinfo; read/write, CLOEXEC, not O_PATH. |
| Supervisor descriptors | Exactly FD 3, the fixed admission file; inode/mount ID must match separately supplied trusted admission identity. |

Each individual profile must pass before comparisons. Duplicate/missing critical
fields, oversized text, missing/changing namespace or FD identity, unsupported
cgroup layouts and inconsistent observations raise `ProcessProofError`. Diagnostic
messages are fixed categories and do not include raw process text or secrets.

Inputs/results are frozen dataclasses; validation performs no I/O or root commands.
The result is `ProcessBoundaryProof`, deliberately **not a string digest** accepted
by the installer's full sandbox-proof callback. Do not serialize/hash this partial
result to bypass the remaining acceptance gate.

## Beginner explanation

A PID is a reusable process number, not a permanent identity. Checking its start
time helps reject accidentally joining observations from two different processes.
A capability is a specific Linux privilege: after setup the scanner may retain
only its approved read capability; the waiting supervisor must retain none.
An FD is an already-open handle. Even a confined process could retain an unwanted
outside directory handle, so checking its list matters as much as checking paths.

Two matching observations are a consistency check, **not an atomic kernel
snapshot or cryptographic attestation**. They cannot prove that nothing changed
and changed back between reads. The root-attacker limitations of the approved
design remain unchanged. Process start ticks have kernel tick precision; they
are not a replacement for pinning the live process with a pidfd during acquisition.

## Supported observation profile

The initial validator expects native Linux system services, cgroup v2 and an
outer procfs observer: supervisor NSpid has one entry, scanner NSpid has two.
It does not silently adapt to containers, extra nested PID namespaces, legacy
cgroup v1 or missing kernel fields. An unsupported profile must fail closed.

The trusted observer must collect from the correct owned unit/process incarnation,
pin relevant identities/namespace handles across reads, enforce its own time and
output bounds, and collect complete descriptor inventories before the scanner
begins opening files. Acquisition is separate from this validator. The child
[observer branch](persistence-process-observer.md) now provides pinned ordinary-user
procfs reads; authorized privileged acquisition and a hard outer deadline remain
missing. It is not installed-service acceptance.

For kernel field meaning, see Linux man-pages on
[process status/NSpid](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
and [fdinfo flags, mount ID and inode](https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html).
The required fdinfo inode field needs kernel support (documented since Linux 5.14).

## Remaining installed acceptance gate

Still separate and mandatory: trustworthy bounded observation acquisition, binary
and service identity, full mount/filesystem allowlist, denied-operation checks,
socket peer authentication, scope freshness, admission persistence and complete
service/worker cleanup within
the approved deadline. Process status flags or a successful snapshot are not a
substitute. No full acceptance report or receipt is generated by this module.

Tests use hand-derived process fixtures, plus a read-only characterization of our
own real `/proc/self/stat` and temporary-file fdinfo. Neither is an installed-helper
test. Host installation requires separate consent; Tasks 3–6 remain gated.

Verification: 64 focused tests; full launcher 243 passed; Ruff format/check and
strict mypy (13 source files) passed. Independent read-only review reran the 64
focused tests and found no issues in this component. This review did not audit
the prior installer or establish installed-service acceptance.
