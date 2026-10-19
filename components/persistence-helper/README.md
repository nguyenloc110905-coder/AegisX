# Persistence helper — development checkpoint

This is an **undeployed collector foundation**, not an enabled feature. The binary
now enters the guarded one-shot native runtime, but ordinary invocation fails
closed: it requires the fixed activated root service and exact setup capabilities.
Do not manually grant capabilities or run the development binary as root. The
consent installer and installed-service sandbox proof are unfinished.

Implementation update (2026-10-19): source pinning, nested-mount rejection,
descriptor read-only mounts, private root/PID/proc construction, outside-FD closure,
capability reduction and scanner/supervisor syscall filtering are assembled into a
single-request runtime and exercised in rootless kernel fixtures. Installer and
installed-service proof remain gates.
Do not interpret a passing namespace fixture as host-root service acceptance.

Runtime/installer enablement remains gated by the
[sandbox acceptance requirements](../../docs/superpowers/specs/2026-10-15-persistence-bootstrap-amendment-design.md).
Plain systemd bind paths do not preserve the declared no-follow source boundary;
the runtime uses no-follow descriptor pins instead of those bind paths.

Read the approved [spec](../../docs/superpowers/specs/2026-10-09-persistence-evidence-foundation-design.md)
and [plan](../../docs/superpowers/plans/2026-10-09-persistence-evidence-foundation.md)
for the full contract.

## Implemented library boundaries

- `scanner.rs`: bounded descriptor-relative fingerprints for three fixed roots;
  configuration text and symlink target contents are never returned. Incomplete
  scopes are not proof of removals.
- `protocol.rs`: bounded version-1 snapshot serialization.
- `server.rs`: kernel peer-UID authentication before collection, strict one-request
  snapshot/status framing and absolute I/O deadlines. Status does not scan or claim
  that a privileged sandbox is ready.
- `access.rs`: root-owned policy loading and a persistent scan-admission lease.
- `activation.rs`: fixed-endpoint systemd listener validation, not full runtime
  sandbox validation.
- `sources.rs`: no-content fixed-source pinning, pre-handoff revalidation and
  descriptor-only read-only mounts; caller must establish the private namespace.
- `privileges.rs`: irreversible scanner/supervisor capability reduction; not
  filesystem or supervisor syscall confinement by itself.
- `syscall_filter.rs`: x86_64 scanner allowlist with bounded filtered-transport
  regression tests; does not create a filesystem sandbox or close host FDs.
- `sandbox.rs`: tested startup predicates for identity/capabilities, read-only
  root mount, hidden credential paths, memory and operation restrictions. These
  are invoked before serving, but cannot independently certify a deployment.
- `mount_topology.rs` / `private_view.rs`: bounded kernel mount-topology checks,
  anonymous read-only private filesystem and only the worker's status/self-FDs;
  no host staging directory, host proc root, credentials or home mounts.
- `runtime_fds.rs`: close inherited descriptors except the single required FD;
  ownership is consumed on branches that never unwind and terminate with `_exit`.
- `runtime.rs`: fixed activation/admission, namespace setup, own-child supervision,
  confinement, authentication and one bounded request; no command execution.
- `supervisor.rs` / `watchdog.rs`: zero-capability wait-only supervisor restricted
  to its own child; process-local 8-second kernel timer starts before blocking
  bootstrap work. The worker uses parent-death signaling with a pidfd race check.

The shared 5-second collection budget starts at runtime entry, not after setup or
request arrival. Expired scopes contain no entries and cannot prove removals.
Missing, unsafe, replaced or nested-mounted roots are incomplete independently;
an empty placeholder is never reported as a successful scan. Supervisor timeout
kills/reaps only its own worker; the outer timer kills its own bootstrap process,
with parent-death protection for the worker. No timer targets a caller-chosen PID.

The agent's strict snapshot decoder and async client are under
`apps/agent/src/aegisx_agent/persistence/`. They are not yet connected to runtime
capture, durable baseline comparison or backend Detection rules.

The development launcher now provides `persistence-check` through
`uv run --project tools/launcher aegisx persistence-check`. This inspects pinned ELF
metadata and the root-controlled cached runtime closure without executing the
artifact. Fixed per-connection unit definitions are rendered by
`tools/launcher/src/aegisx_launcher/persistence_installer.py` and tested with the
distro systemd parser. These are preparation checks only: no installer transaction,
consent receipt, runtime-file provisioning or installed-service proof exists yet.

## Policy and admission behavior

Production policy path: `/etc/aegisx/persistence-collector.json`. Version 1 contains
only `version` and `authorized_uid`; root, invalid/bool/duplicate/unknown fields
are rejected. The authorized UID must be a non-root user, never derived from a
request. The policy must be a regular single-link root-owned file under a
root-owned non-group/world-writable parent. All path components are opened without
following symlinks. The file inode is pinned before readable open; metadata is
checked again after the bounded read.

Production admission-state path: `/run/aegisx-persistence/rate`. The primitive
requires a safely provisioned file and **does not create/reset a missing file**.
An empty file represents first admission. The complete record is 64 bytes:
8-byte format marker, 16-byte boot UUID, 8-byte big-endian boottime nanoseconds,
and 32-byte SHA-256 of the preceding 32 bytes. It contains no telemetry or secret.

An exclusive nonblocking `flock` is retained for the lifetime of the returned
`RateGuard`. Admission records are written and synced before returning the guard;
the eventual caller must retain it through the complete request/scan response.
A failed scan must not refund the reservation. Another process cannot acquire
the lease while it is held, and reopening preserves the minimum 30-second interval
within the same boot. Exactly 30 seconds is allowed; a regressing clock is not.
A genuine new boot permits admission with a fresh interval.

Malformed length/magic/checksum, an unsafe inode/parent or I/O failure rejects
admission without treating it as a new boot. The checksum is a corruption guard,
**not authentication or crash-atomic replacement**. A privileged writer could
recompute it. Interrupted writes can leave the helper unavailable until controlled
repair; no silent fail-open reset is implemented. Safe provisioning and repair
must be part of the unfinished privileged installer/runtime boundary.

## Activation behavior

The production runtime uses the connected-stream adapter: one accepted AF_UNIX
stream on FD 3, actual activation PID, fixed endpoint, authorized peer UID and
exact setup capabilities. It creates its own fresh mount/PID/network namespaces
before pinning fixed host sources. Descriptors must originate in the mount
namespace used for `open_tree`; pinning before that namespace switch was found
to fail with EINVAL in the assembled kernel fixture and was corrected.

The earlier **listener-only library primitive**, not the runtime entrypoint, has
the following distinct contract:

The public adapter takes no endpoint/UID/FD argument. It requires effective UID 0,
PID 1, `LISTEN_PID=1`, `LISTEN_FDS=1` and `LISTEN_FDNAMES=persistence`. The PID guard
is intended for the private-PID runtime needed to expose the helper's own self-FDs
without exposing host processes. systemd v259's
[environment construction](https://github.com/systemd/systemd/blob/v259/src/core/exec-invoke.c)
sets the activation PID to 1 when its PID namespace is requested; this source
inspection is not a deployed-service test.

Before duplicating descriptor 3, the adapter checks kernel `SO_TYPE=SOCK_STREAM`,
`SO_DOMAIN=AF_UNIX`, `SO_ACCEPTCONN=1` and creator `SO_PEERCRED.uid=0`. The duplicated
listener's pathname must equal `/run/aegisx-persistence/collector.sock`. A connected
stream, datagram, TCP listener, wrong creator or wrong path cannot pass. The
original manager descriptor stays open. Activation variables alone are not trust.

Tests use real unprivileged local sockets and private fixture endpoints/owners;
these alternatives are not exposed by the production adapter. Rootless namespace
fixtures exercise capability confinement, hidden synthetic credential paths,
denied mutation/network calls and fresh crontab after replacement. They do not
prove installed root-service readiness or protected-host behavior; those checks
remain mandatory before runtime deployment or plan Tasks 3–6.

## Development verification

From the repository/worktree root:

```sh
cargo test --manifest-path components/persistence-helper/Cargo.toml
cargo fmt --manifest-path components/persistence-helper/Cargo.toml --check
cargo clippy --manifest-path components/persistence-helper/Cargo.toml --all-targets -- -D warnings
uv run --project apps/agent pytest apps/agent/tests -q
```

Latest checkpoint: 79 native tests (78 library + 1 binary entrypoint), in debug and
release builds, and 291 agent
tests passed. The native runtime test exercises eight fixture modes: valid,
missing root, nested mount, malformed request, wrong peer, silent peer, owned-worker
deadline and expired scan budget. These are focused
foundation/regression checks, not a malware coverage benchmark or end-to-end
Persistence acceptance.
