# Persistence native acquisition verifier

Checkpoint: 2026-10-21, `feature/persistence-native-verifier`, based on
`86000b2`. This implements native acquisition only. It is **not** installed-host
acceptance, a usable Persistence collector integration or permission to start
the original Persistence Tasks 3–6.

## Boundary and protocol

The no-argument binary's only production location is
`/usr/libexec/aegisx/aegisx-persistence-verify`. It refuses ordinary invocation,
caller selectors, unexpected inherited descriptors and unsanitized environments.
No checkout Python becomes root. No installed artifacts or services were changed
while developing this checkpoint.

After trusted startup, the native verifier retains exactly `DAC_READ_SEARCH` and
`SYS_PTRACE` in effective/permitted/bounding sets, clears inheritable/ambient sets
and requires NoNewPrivs. It authenticates the local system-manager bus, takes an
initial inventory and installs a default-deny filter before accepting controls.
The filter prohibits ptrace, process-memory reads, target signals, execution,
fork, namespace entry, mount, new network sockets and filesystem mutation.

The private channel uses four-byte big-endian lengths and strict JSON controls:

1. Native `READY` supplies a fresh 128-bit nonce after baseline inventory.
2. The future ordinary-user coordinator connects to the collector, then sends
   `OBSERVE` with version 1 and that nonce. No PID, path or unit is accepted.
3. Native selects exactly one fresh invocation using the fixed systemd template,
   InvocationID, MainPID and cgroup; any drop-in currently refuses verification.
4. Native emits `OBSERVED` containing an `acquisition_only: true` report. Both
   selected processes must still be live. This is not an acceptance digest.
5. The coordinator must validate the report and complete a legitimate collector
   request before sending `FINISH`, then close its control write pipe. Native
   requires EOF; extra controls or even one trailing byte are rejected.
6. Native checks exits through retained pidfds, rejects replaced invocation or
   executable identities, and emits `FINISHED` only after those checks.

The coordinator and full acceptance adapter are **not implemented here**.
Receiving a native report or `FINISHED` alone must never enable Persistence.

## Evidence and budgets

Process directories, pidfds, executable identities and namespace handles are
pinned. Two bounded kernel samples per process record stat/status/cgroup,
namespace links, descriptor targets and fdinfo. Role checks enforce the existing
supervisor/scanner UID, capability, PID namespace, NoNewPrivs and seccomp profiles.
The fixed rate-state identity and source metadata are independently inspected;
changed source metadata causes rejection. Unavailable source metadata is explicit,
not proof that the source is empty or absent.

The collector's detached private root can make `/proc/PID/mountinfo` empty.
That field is optional supplemental evidence, never an empty successful proof.
The verifier instead walks the entire bounded reachable private view using pinned
O_PATH/no-follow handles, actual statx mount IDs, filesystem types and fstatvfs
RO/NOSUID/NODEV/NOEXEC flags. It checks the fixed skeleton, source/proc mount
edges, private proc links and before/after metadata/directory stability. The graph
contains at most 4,128 objects, source depth four, 4,096-byte paths and 1 MiB of
serialized JSON including array punctuation. Excess or uncertainty refuses; it
does not truncate. This is a sampled metadata view, not an atomic filesystem
snapshot, signed attestation or malware assessment.

The verifier has a kernel CLOCK_BOOTTIME 12-second self-kill deadline and 128 MiB
address-space limit. Controls are at most 4 KiB, ordinary metadata 64 KiB and the
total output 4 MiB. Observation acquisition, serialization and delivery share a
1.5-second phase budget, additionally capped at the supervisor's kernel birth
tick (rounded down) plus two seconds on CLOCK_BOOTTIME. This is conservative:
it can reject a slow but legitimate startup rather than extend the collector's
unchanged two-second request-read window. Delivery to a pipe does not prove the
coordinator consumed it or submitted a timely request: the future coordinator
must enforce its connection deadline and require a valid collector response.
Scan and service limits remain five and eight seconds respectively.

Pre-READY preparation failures exit 2 with bounded diagnostics. Protocol,
observation, output-backpressure or finish failure after READY exits 3 (completion
uncertain), never an acceptance result. The verifier never kills a selected
collector or changes units to recover. Future transactional code must retain its
recovery protection until actual owned completion is established.

## Trust and known gates

The verifier is native trusted code. Its root-authenticated system-bus connection
has authority beyond the two capability bits: fixed read-only methods and strict
inputs are software guards, not containment of an arbitrary compromise of this
native TCB. Future installation must verify both executable loader/dependency
closures, including the verifier's `libsystemd.so.0` dependency. The collector's
release artifact does not acquire that dependency in this checkpoint.

Read-only inspection found Fedora's global service drop-in
`/usr/lib/systemd/system/service.d/10-timeout-abort.conf`
(`TimeoutStopFailureMode=abort`). The current strict DropInPaths policy rejects
it; it has not been removed, masked or implicitly approved. Compatibility and
the complete installed acceptance gate remain unresolved. No SELinux relaxation,
sudo, root install, new file capabilities or host service test was performed.

Other remaining work: ordinary-user coordinator, complete negative-probe/full
acceptance adapter, receipt v2, transactional integration/consent CLI, explicit
consent for host installation, real installed acceptance and full repository
verification. Unit/rootless namespace fixtures do not replace these gates.

## Reading order

1. `components/persistence-helper/src/bin/aegisx-persistence-verify.rs`
2. `src/verification/mod.rs` — entrypoint, acquisition, retained lifetime.
3. `src/verification/session.rs` — strict framed lifecycle and output budgets.
4. `src/verification/manager.rs` — fixed native system-manager selection.
5. `src/verification/process.rs` — pinned kernel metadata and private-view walk.
6. `src/verification/filter.rs`, `src/privileges.rs` — syscall/capability boundary.
7. `tests/verifier_*.rs` and runtime's rootless `observe` fixture.

Source paths after the first entry are relative to `components/persistence-helper/`.
