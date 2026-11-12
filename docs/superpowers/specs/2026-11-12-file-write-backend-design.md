# Successful file-write backend: bounded feasibility slice

This implements the user's approved next step, not the full ransomware pack.
Engineering choice: extend the existing Rust/libbpf CO-RE helper library, not
inotify (no writer attribution) or a new fanotify privilege boundary. Keep the
backend unregistered: no CLI option, helper installation, daily capture, transport
Event, Incident policy or permission/consent reuse is introduced.

## Contract

Observe `fexit/vfs_write` only. Emit only positive returned byte counts no greater
than requested count, for regular files. This proves the synchronous VFS call
reported bytes written; it does not prove physical durability, encryption or harm.
No writev, mmap, io_uring, rename or truncation coverage is claimed.

Require an explicit nonzero host TGID and exact kernel process-leader
start_boottime_ns. Filter every record on both; handle worker threads using their
own TID/start and group leader's start. Never guess incarnation from PID or
userspace /proc clock-tick conversion. These values will come from verified
process evidence in a later integration, not automatic PID-only enrollment here.

Metadata only: boot-relative completion time, leader/task start, TGID/TID,
returned bytes, kernel inode/generation, superblock dev major/minor and filesystem
magic. No paths or contents. These are kernel observations, NOT portable stat
identities or proven unique file IDs across filesystems/subvolumes/inode reuse.
Boot/session identity must be supplied by later transport integration; no record
may become a distinct-file counter or ransomware verdict using this tuple alone.

Fix ring size at 1MiB and successful selected-call admission at 1024 per collector
lifetime. No unbounded userspace queue. Report produced, ring lost, selected,
read errors and limit suppressed counters; suppressed observations are incomplete
coverage, never a clean bill of health. Reject invalid scope before BPF load.
Expose bounded consumption (1..1024), with strict byte-layout/semantic validation.
Drop detaches programs; load/attach failure never changes process collection.

## Verification boundary

Unit tests: positive/invalid byte counts, ABI, malformed size/version/reserved,
time ordering, incomplete identities, non-regular files and invalid scope before
privileged load. Compile BPF object and Rust; run whole helper suite. Do not load
new tracing programs on the host or change capabilities in this slice.

Native verifier/attach and syscall-oracle comparison remain required in an owned
VM before any production registration. BTF availability and compiler success do
not prove kernel verifier acceptance. No new externally accepted event semantics
or approved 6A workflow is changed by this dormant library backend.
