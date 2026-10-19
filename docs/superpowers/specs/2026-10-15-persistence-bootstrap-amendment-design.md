# Persistence bootstrap — security-boundary amendment

Date: 2026-10-15
Status: implementation proceeding under the user's repeated go-ahead, most recently
2026-10-19. Native primitives partially implemented; full sandbox acceptance and
separate installation consent remain required. Not deployed.

## Purpose and precedence

Resolve the source-symlink and stale-bind gate recorded in
[the gate report](../../validation/2026-10-13-persistence-sandbox-gate.md).
This amends only the privilege, activation and filesystem-view construction in
[the original design](2026-10-09-persistence-evidence-foundation-design.md).
The original Event semantics, roots, bounds, journal atomicity, low/5 rules,
retention, consent and Incident 6A boundaries remain binding.

This is a real privilege expansion during setup, not merely another read-only
guard. The user authorized continuing implementation after the amendment was
presented. Separate host-install consent and runtime proof are still required
before deployment. The existing production entrypoint stays disabled.

## Chosen approach and alternatives

Use a fixed native bootstrap for each authenticated connection. It pins declared
host objects before creating a fresh private filesystem view. A confined worker
then handles exactly one existing protocol-v1 request. There is no long-running
broker retaining mount privileges, shell, caller-selected path or setup API.
The initial implementation keeps both phases in one installed native executable;
it forks a fixed worker path in code, never execs a second binary or accepts a
caller-selectable stage. Stage transitions are internal, not command-line options.

Rejected: plain systemd bind source paths plus lstat checks, because checks and
later pathname resolution can disagree. Rejected: exposing all `/etc`, because
that broadens the approved read boundary. An unprivileged-only collector would
reduce coverage and is not substituted silently for the approved system scopes.

```text
systemd owns fixed socket; accepts connection
  -> native bootstrap: validate activation + peer + policy + global admission
  -> pin fixed sources without following links; construct fresh private view
  -> confined worker: discard setup capabilities and outside descriptors
  -> verify confinement; parse one snapshot/status request; respond; exit
  -> existing unprivileged client -> atomic journal -> Event/Detection -> console
```

## Activation and executable trust

- Change the socket to `Accept=yes`, `MaxConnections=1`, with a templated service
  and explicit `FileDescriptorName=persistence`. Keep the fixed endpoint and
  root-owned non-client-writable parent directory. Socket access is limited to
  the configured UID; kernel peer UID is independently checked.
- The bootstrap validates exactly one connected AF_UNIX/SOCK_STREAM descriptor:
  local endpoint, connected peer UID, non-listening state and activation metadata
  for its actual PID. Environment variables alone do not establish trust.
  The old listener/PID-1 activation predicate is intentionally replaced, not bypassed.
- systemd, not an unprivileged caller, starts a fixed root-owned executable
  outside the checkout. No setuid bit, file capabilities or passwordless sudo.
  Parent paths, executable and dynamic loader/dependencies must be trusted,
  root-owned and not group/world writable. Use a fixed sanitized environment.
- Before isolation, read only fixed policy/admission/boot metadata and perform
  kernel peer checks. Do not parse client JSON, read configuration contents,
  load plugins or execute another program during the bootstrap stage.
- Reserve the existing cross-process admission lease before setup. Retain the
  lease through response/cleanup, including failure; do not refund a failed scan.
  The initial implementation applies the 30-second gate to all connections,
  including status, to prevent status-triggered setup storms. Launcher status
  must not poll the helper rapidly or claim that refusal means evidence is absent.

## Two privilege phases

| Process/stage | Effective/permitted/bounding capabilities | Allowed responsibility |
| --- | --- | --- |
| Native setup | DAC_READ_SEARCH, SYS_ADMIN, SYS_CHROOT, SETPCAP only | Pin fixed sources; create private mount/PID view; make mounts read-only; drop privileges |
| Confined scanner | DAC_READ_SEARCH only | Existing bounded metadata/hash scan and one bounded response |
| Setup supervisor after spawning worker | None | Close host descriptors, wait/reap, retain admission lease, exit |
| Python agent/API/console | None added | Existing unprivileged processing |

Ambient and inheritable capability sets are empty in every phase. Setup occurs
in a private mount namespace with recursively private propagation before mounting
anything. No mount operation may propagate into the host namespace. Never grant
SYS_ADMIN to the scanner or leave a supervisor with setup capabilities.
The supervisor also sets no-new-privileges and a wait/reap-only seccomp policy:
no new file opens, executable launch, process creation, sockets or namespace
operations after handoff. It never parses a worker telemetry response. Closing
host descriptors and having zero capabilities do not alone restrict UID 0.

The worker has its own PID namespace and private proc view, so its validated
self-FD reopening does not expose host processes. Before reading client bytes it
must have: the scanner capability mask above, no-new-privileges, seccomp,
read-only filesystem view, closed outside-root/mount/namespace descriptors, and
no route to another executable or privileged stage. Deny exec, process creation,
ptrace, namespace/mount operations, open-by-handle, link creation, file mutations
and external socket creation. A failed drop/filter/confinement check aborts.

UID 0 alone is not the sandbox. Closed descriptors, the filesystem view,
capability masks and syscall restrictions must all be verified. The bootstrap is
part of the trusted computing base and temporarily has powerful host access;
a compromise there is not covered by scanner confinement.

## Source pinning and freshness

- Resolve `/etc/systemd/system`, `/etc/crontab`, `/etc/cron.d` from trusted host
  directory descriptors, with no symlink or magic-link traversal in any component.
  With `openat2`, use `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS`
  and validate the resulting inode type; O_PATH/O_NOFOLLOW alone can return a
  descriptor to a link and therefore is not sufficient validation.
- Pin regular-file or directory objects, not caller strings. Construct detached,
  non-recursive mounts from those descriptors using `open_tree` with
  `AT_EMPTY_PATH`, then attach by descriptor with `move_mount`. Set read-only,
  nodev, nosuid and noexec before exposing them to the scanner. No fallback to
  pathname bind sources, `/proc/self/fd` mount strings or an unrestricted view.
- Unsupported syscalls, unsafe source types, symlink ancestors, nested source
  mounts, mount-identity mismatches and observed source replacement invalidate
  the affected scope. Do not substitute an empty complete scope. Unsupported
  whole-view setup rejects the connection without a successful snapshot.
- Preserve missing/unsafe-scope outcomes in a bounded internal bootstrap manifest
  passed directly to the worker, not taken from client input. An empty mount-point
  placeholder is never scanned as a complete empty host directory. Independent
  safely pinned scopes may still be scanned; the original protocol reports the
  other scopes incomplete with empty entries and an existing bounded category.
- The private root is newly provisioned from fixed trusted locations on every
  connection. Only approved sources, fixed runtime dependencies, private proc,
  boot ID and necessary private runtime state are exposed. Fixed negative probes
  alone do not prove this allowlist; actual mount/FD inspection is required.
- Re-resolve no-follow source identity before worker handoff and compare it with
  the pinned identity. A detected replacement makes the scope incomplete.
  Scope intervals include pinning/setup as well as content reads; the existing
  5-second snapshot budget includes these steps rather than hiding setup time.
- A fresh connection always repins the current `/etc/crontab` inode. This prevents
  an indefinitely stale bind after atomic replacement. Pinning is not an atomic
  host snapshot: replacement after the last check can race with that scan and is
  revisited on the next scan. Do not claim continuous pathname identity or perfect
  race detection. Never retain detached source mounts between connections.
- Setup/response/cleanup have a fixed total service deadline of 8 seconds,
  matching the existing client timeout. A timeout is failure, not partial success.
  Request/read/write sub-deadlines are capped by that same absolute deadline;
  do not add their individual timeouts to extend the total beyond 8 seconds.
  Close/reap the entire owned process group via the service cgroup; do not kill
  a caller-supplied PID or remove any observed host configuration.

## Evidence and failure behavior

No baseline advances until the original atomic journal operation commits the
accepted snapshot and emitted Events. Setup, peer, timeout, malformed response,
scope incompleteness or unsafe-view failures preserve all existing evidence.
The unprivileged coordinator records bounded degradation and rebaselines on
recovery; it never infers changes across an unobserved interval.

Protocol v1 payloads remain fingerprints and scan identities, not raw contents,
mount handles or configuration text. A root peer is transport authentication,
not remote attestation. Status must not report scanner readiness without runtime
checks. Neither this amendment nor a config-change rule creates an Incident,
confirms malware, proves execution or performs a response action.

## Implementation impact and acceptance gate

Replace activation tests to cover the connected descriptor and actual bootstrap
PID. Keep scanner PID-1 checks in the confined worker. Add native source-pinning,
view-construction, irreversible capability-drop and supervisor cleanup modules;
wire the production entrypoint only after their failure cases are tested.
Update the existing installer, unit-template, consent and rollback plan to install
both trusted phases and explain temporary setup capabilities explicitly.

Mandatory tests before enabling the service:

1. Raw root/ancestor symlinks, final-link O_PATH descriptors, source swaps and
   nested mounts are rejected without reading their targets.
2. Every setup failure leaves host mounts unchanged and no live owned worker,
   outside FD, leaked lease, emitted config Event or advanced baseline.
3. Replacing crontab atomically between connections exposes the new inode;
   replacement detected before handoff is incomplete, not a fabricated removal.
4. Client JSON is never parsed and config bytes never read before confinement.
   Wrong peer, forged activation, concurrent clients and request flooding fail.
5. Kernel-observed worker/supervisor capabilities match the table; recovery of
   setup privileges, exec, host credential access, outside-FD traversal, writes,
   mount changes and external networking are denied using harmless fixtures.
6. Installed service proves legitimate scanning, exact limits, 8-second cleanup,
   lease persistence and rollback, while existing eBPF capture stays unaffected.
7. Run the original agent/API/PostgreSQL/launcher and native verification and
   benign end-to-end acceptance before claiming Persistence is usable.

These are required proofs, not claims they passed. Target kernel/systemd support
must be established by a consented host probe; unit tests cannot replace it.
Review of this written amendment precedes the updated implementation plan.
Do not start the original plan's Tasks 3–6 until the sandbox gate passes.

## Primary references

- [systemd v259 socket activation](https://github.com/systemd/systemd/blob/v259/man/systemd.socket.xml): per-connection service instances, descriptor names and connection bounds.
- [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html): no-follow resolution and the final-component O_PATH caveat.
- [open_tree](https://man7.org/linux/man-pages/man2/open_tree.2.html) and [move_mount](https://man7.org/linux/man-pages/man2/move_mount.2.html): descriptor-based mount construction.
- [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html): setup capabilities and irreversible bounding-set reduction.
