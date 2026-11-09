# Ransomware pack: file evidence decision note

Status: source/API research, not an approved collector design or implementation.
User approved developing behavioral detection packs and improving source as needed.
No helper, permission, event schema, scoring policy or daily runtime changed here.

## Product requirement

Identify harmful multi-file behavior using evidence of operations and their actual
process incarnation. Demonstrate it with disposable files and legitimate bulk-job
controls. Do not infer encryption from a suffix, temporary execution, CPU usage or
the name of a lab fixture. A high-priority result needs a specified behavioral
predicate and native acceptance, not a larger arbitrary score.

Current source has realtime process/credential/exec-file context, an acknowledged
SQLite journal and typed HTTP ingestion, but no file-mutation Event family. Reuse
that transport/persistence architecture. Do not create a second independent daemon
stack or change accepted Incident semantics just to get an alert.

## Evidence options

| Option | Useful property | Limitation for this pack | Decision |
|---|---|---|---|
| inotify, ordinary user | Directory/file change notification without a new privileged helper | Does not identify responsible process; not automatically recursive; watches/races/queue overflow need handling | Suitable for directory notifications, not enough alone for a process-attributed attack finding |
| fanotify | File/mount notifications and supported process/PIDFD information; permission events exist for future enforcement use cases | An event's exact semantics matter: close-after-write-open is not evidence that content was encrypted, and the closer is not necessarily the writer. Supported flags, privileges and filesystems vary | Do not introduce a broad privileged file-access boundary by default; not selected as a shortcut to an encryption verdict |
| Extend existing CO-RE/eBPF helper | Opportunity to capture successful operations and current task identity in the kernel, reusing existing architecture | Hook ABI/helper availability, file scope/identity, async operations and unobserved I/O paths require a native feasibility gate | Preferred investigation direction, conditional on proving those contracts; not yet an approved implementation |

The recommendation is engineering analysis, not a claim that CO-RE makes any hook
or file identity portable. In particular, the existing exec provenance explicitly
distinguishes kernel inode/superblock identity from portable userspace fstat identity.
Do not seed a file-scope filter with a presumed equivalence between those identities.

## Mandatory feasibility questions before writing the full pack design

1. Select exact observation points and verify they report successful completed
   operations, not merely permission checks or syscall entry. Partial successful
   writes must preserve returned byte counts; errors and async-queued returns must
   not become completed writes. Avoid double counting nested observation points.
2. Preserve device/boot/process-incarnation identity, with task identity where
   necessary. PID alone and temporal proximity to a directory notification are
   insufficient. Distinguish process actor from another process sharing a file FD.
3. Define file identity, inode reuse boundaries and selected-directory scope for
   ext4 and Btrfs. Hardlinks, unlink/open FD, rename, mount namespaces and truncated
   or unavailable paths must not produce invented pathname or scope certainty.
4. Explicitly enumerate covered I/O paths and blind spots: write/pwrite/writev,
   memory-mapped dirtying, truncation, rename replacement, copy/clone operations,
   asynchronous I/O and remote filesystems. Unobserved paths remain coverage gaps.
5. Prove bounded filtering, buffering and loss reporting. Do not send every write
   on the entire host by default or treat event count as distinct-file count.
6. Keep payloads metadata-only unless a separate content-privacy decision is made.
   No file contents, buffers, passwords, arbitrary user memory or raw environment
   capture. Content entropy alone is not evidence of malicious encryption.
7. Confirm the minimal capability/consent boundary. Target reuse of the existing
   small root-owned helper model; do not silently grant CAP_SYS_ADMIN, run the
   Python agent as root, or reuse process consent as file-monitoring consent.
8. Maintain journal-before-ACK and offline/restart identity/idempotency. Any local
   aggregation must be versioned and must not discard the evidence required to
   explain a rule match. State saturation produces an explicit incomplete result.

## Native gate and resource bounds

Run only in an owned disposable VM after its machine identity and scoped test
recipe are established. Start with one vCPU/768MiB guest, host VM cap1GiB, and no
concurrent heavy builds. Do not boot with host MemAvailable below2500MiB; stop only
the owned lab workload if host available RAM drops below1000MiB. No host folders,
real documents, real credentials, live malware, public scanning or network flood.

Use fixed harmless fixtures to compare syscall results with captured metadata:
successful/failed/short writes, shared FD with fork, same-PID reuse, unlink/rename,
multiple writers, legitimate bulk rewrite, mmap and unsupported-path controls.
Then validate agent journal reopen, exact HTTP/PostgreSQL readback, replay and loss
behavior. A source-only check or injected Event is not native acceptance.

Only after this evidence gate should the design fix exact state windows, resource
caps, behavior predicates, deduplication/grouping, score thresholds including their
maximum condition, Incident policy and user explanation. These must be reviewed
together, with attack-like and legitimate cases; no collector-only milestone is
presented as a completed ransomware detection pack.

## Primary API references reviewed

- [inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html): actor-information limitations, nonrecursive watches, races and overflow.
- [fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html) and [fanotify_init(2)](https://man7.org/linux/man-pages/man2/fanotify_init.2.html): notification semantics, PIDFD/flags and privilege distinctions. Not all fanotify configurations require the same privileges.
- [Kernel BPF design Q&A](https://docs.kernel.org/bpf/bpf_design_QA.html): kernel attachment points are not a blanket stable interface guarantee.
- [Kernel BPF ring buffer documentation](https://www.kernel.org/doc/html/latest/bpf/ringbuf.html): ordering/reservation mechanics; use explicit application loss accounting rather than assuming a ring cannot lose observations.

This note records the concrete dependency and rejected shortcuts. It does not
authorize a new privileged collector, establish full kernel compatibility, choose
an exact implementation hook, or claim additional malware coverage.
