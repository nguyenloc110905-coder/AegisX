# Persistence helper — development checkpoint

This is an **undeployed collector foundation**, not an enabled feature. The binary
still exits with an unavailable message; it does not invoke the library guards or
start a listener. Do not manually grant capabilities or run the development binary
as root. The consent installer and actual sandbox proof are unfinished.

Implementation update (2026-10-19): source pinning and descriptor read-only mount
primitives, connected activation, capability reduction and scanner syscall filtering
are implemented and exercised in rootless kernel fixtures. They are not yet wired
into a complete private runtime. Nested-mount rejection, outside-FD closure,
supervisor wait-only filtering, installer and installed-service proof remain gates.
Do not interpret a passing namespace fixture as host-root service acceptance.

Runtime/installer enablement remains gated by the
[sandbox acceptance requirements](../../docs/superpowers/specs/2026-10-15-persistence-bootstrap-amendment-design.md).
Plain systemd bind paths do not preserve the declared no-follow source boundary;
the new descriptor primitives are not yet a complete confined bootstrap.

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
  are not yet invoked by main and cannot independently certify the entire view.

The agent's strict snapshot decoder and async client are under
`apps/agent/src/aegisx_agent/persistence/`. They are not yet connected to runtime
capture, durable baseline comparison or backend Detection rules.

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
these alternatives are not exposed by the production adapter. No test here proves
root service readiness, capability confinement, inaccessible host credentials,
blocked mutation/network syscalls or fresh `/etc/crontab` after atomic replacement.
Those checks remain mandatory before runtime deployment or plan Tasks 3–6.

## Development verification

From the repository/worktree root:

```sh
cargo test --manifest-path components/persistence-helper/Cargo.toml
cargo fmt --manifest-path components/persistence-helper/Cargo.toml --check
cargo clippy --manifest-path components/persistence-helper/Cargo.toml --all-targets -- -D warnings
uv run --project apps/agent pytest apps/agent/tests -q
```

Latest checkpoint: 53 native and 291 agent tests passed. These are focused
foundation/regression checks, not a malware coverage benchmark or end-to-end
Persistence acceptance.
