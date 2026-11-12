# File-write backend: native feasibility, 2026-11-12

Status: **basic synchronous writes and sequential admission limit verified in one
owned VM**. Not a ransomware rule, production collector rollout or full pack.
Backend source: `da45fbb`; new proof program:
`components/ebpf-helper/examples/file_writes_native.rs`.

## Isolation and exact artifacts

- Host RAM available before VM start: about 3.8GiB; later samples remained above
  3.5GiB. No claim about unsampled moments. Guest 768MiB, 1vCPU; QEMU cgroup
  MemoryMax1GiB, MemoryHigh900MiB, no swap, CPUQuota75%, TasksMax128.
  Observed final-run cgroup memory peak879,579,136bytes (includes QEMU overhead).
- New private overlay at
  `~/.local/state/aegisx-lab/file-write-20261112-1Jzb3x/guest.qcow2`, backing the
  existing stopped low-memory lab image read-only. No shared host filesystem,
  daily database/token or writable backing disk. Restricted user networking;
  only pinned-key SSH on127.0.0.1:58224 was used. No public target or live malware.
- Ubuntu24.04.5, kernel6.8.0-147-generic, controlled fixture on ext4;
  machine ID1740693dab334ff094e54c9e98c0a8b3. KVM detection and root-owned
  purpose/machine authorization marker checked before any BPF load.
- Native program root-owned0755 inside guest, only CAP_BPF/CAP_PERFMON while
  loading; Rust and Python run as UID/EUID1000. Single-thread proof drops
  effective/permitted/inheritable/ambient capabilities and sets NoNewPrivs before
  GO. Those four capability sets and NoNewPrivs are explicitly checked in proc.
  The capability bounding set is not asserted empty.
- Final native executable SHA256:
  `9ee49ead4d7eddcdc30ce4ce8413af1a9bed0a894975924d15bd0dad9fdef14c`.
  Oracle SHA256:
  `6dfb6da80700ad21f5385cd8d2bb47032750507072c379ff6713ebe13a398c1e`.
  Both hashes matched host/guest. Program also embeds exact oracle source bytes
  and rejects a different installed file before loading BPF. Oracle parent
  directories must be root-owned/non-writable by group/others; Python uses `-I`,
  `-B` and an empty inherited environment.

## Final native results, same executable bytes

| Mode | Real workload | Produced | Selected positive calls | Limit suppressed | Ring lost / read errors |
|---|---|---:|---:|---:|---:|
| `--native` | Seven oracle operations; synchronous write8 and pwrite4 captured | 2 | 3 | 0 | 0 / 0 |
| `--native-pressure` | 1100 successful one-byte regular-file writes | 1024 | 1101 | 77 | 0 / 0 |

Basic proof checks exact oracle schema/kind, child PID, operation order and returned
byte counts. It checks each kernel record against exact fork-derived process
incarnation, the controlled file's inode and ext4 magic; sorted captured bytes
are exactly[4,8]. The failed read-only write, writev, mmap, rename and truncate do
not manufacture extra positive `vfs_write` records for this fixture. Their absence
is a documented coverage limit, NOT successful detection of those operations.

Pressure proof checks1024 records, each one byte for the same controlled file,
plus reported admission suppression. `selected` and `limit_suppressed` count
positive scoped calls before the regular-file filter. The final stdout JSON is
one additional successful pipe write: therefore77 suppressed calls are **not77
proven missed regular-file writes**. The fixture independently confirms1100
regular-file writes;76 of those exceeded the1024 admission budget. Normal mode
also counts its stdout pipe call, explaining selected3/produced2.

Both modes exit0 after actual verifier/load/attach and ring consumption. This is
not merely decoder injection or BTF/compile evidence. It is still limited to this
kernel/filesystem/fixture and sequential load, not generic CO-RE compatibility.

## Reproduction boundary

Build without activation on the development host:

```bash
cargo build --offline -j 1 --manifest-path components/ebpf-helper/Cargo.toml --example file_writes_native
```

Stage the program and the exact oracle only inside a disposable, identified VM at
`/opt/aegisx-file-write-lab/`, root-owned/non-writable. The marker
`/etc/aegisx-file-write-lab` must contain purpose=file-write-native-proof,
approved_by=user, disposable=true and the exact machine_id. Temporarily grant
only cap_bpf,cap_perfmon=ep to the root-owned native executable there. As the
ordinary guest user, never guest root:

```bash
timeout 35s env AEGISX_FILE_WRITE_VM_ID=1740693dab334ff094e54c9e98c0a8b3 /opt/aegisx-file-write-lab/file-writes-native --native
timeout 35s env AEGISX_FILE_WRITE_VM_ID=1740693dab334ff094e54c9e98c0a8b3 /opt/aegisx-file-write-lab/file-writes-native --native-pressure
```

These commands intentionally reject other machine IDs without a corresponding
authorized VM marker. Do not copy the marker to a real endpoint. After testing,
remove the executable's file capabilities and shut down the owned VM.

Parent-side READY/report reads have byte limits and deadlines; child exit is
bounded and a kill+wait guard reaps on panic. Python also has a15second alarm.
Successful runs verify scratch removal. Forced termination can leave small
scratch files only inside the disposable overlay; no failure-path universal
filesystem cleanup is claimed.

## Failures kept visible / review

1. First VM launch hit TasksMax64: QEMU reported thread creation failure and
   aborted, peak740.4MiB. Raised only this transient VM's task bound to128;
   retained the1GiB memory limit and later disabled core dumps for this unit.
   Initial serial/crash diagnostics remain private; no host policy was changed.
2. Initial libtest proof failed the capability assertion: it omitted the separate
   drop_process_capabilities call, and libtest runs the case in a worker thread.
   Replaced it with a single-thread standalone program, explicitly dropped
   capabilities and kept the assertions. No failed run is counted as acceptance.
3. Next proof collected3 rather than2 records. Diagnostic inode/size tuples and
   guest Python source showed a genuine4byte writable-tempdir probe on a different
   file. Initialized tempfile before READY rather than weakening the exact2record
   assertion or hiding records by post-filtering their inode. Earlier successful
   runs on intermediate binaries are not the final-artifact acceptance above.
4. Independent read-only reviewer found two Important proof-harness issues:
   Python source/import trust and blocking/orphan behavior. Fixed with isolated
   Python, trusted ancestors, embedded-source equality, parent deadlines and
   kill+reap ownership. Also checked effective UID, all four active capability
   sets and exact oracle operations. Native cases rerun on the final bytes above.
   Reviewer did not independently execute VM tests; fixes have local helper tests.

## Checks and remaining gates

- Whole helper `cargo test --offline -j1 --all-targets`:53passed,1 existing exec
  provenance native test ignored. Three new unprivileged fixture tests cover a
  valid READY line, oversized output rejection and deadline/kill/reap behavior.
- All-target Clippy `-D warnings`, cargo fmt check and Git whitespace pass.
- Standalone Python oracle suite:3passed.
- No API/agent/PostgreSQL suite rerun; those applications were unchanged.

Still unverified: native worker threads/exec de-threading, actual PID reuse,
short writes, error-read injection, parallel admission, genuine ring saturation,
callback corruption/sticky fatal faults, high-volume teardown, other filesystems
and kernels. Kernel inode/superblock observations are not portable unique file
identities, content trust or encryption evidence. Directory scope, privacy/consent,
transport/journal integration, file identity semantics and full behavioral
scoring/benign controls must be settled before endpoint rollout.

No Event, rule, scoring, Incident, Decision/Response, installation, host helper,
host capability, service configuration, main merge or remote push changed here.

## Shutdown / retained lab debt

Guest test file capabilities were removed and their absence verified before
poweroff. Host transient VM unit is inactive and58224 no longer listens. Retained
overlay/logs are private reproduction artifacts, not a released image.
Post-shutdown `qemu-img check --output=json` exited3 with48 leaked clusters
(about3MiB), check-errors0. QEMU describes these as wasted allocation rather than
data corruption; this is NOT a clean-image check pass. The initial aborted boot
occurred earlier, but the leak's cause was not independently established. No
repair/discard/rebase was performed on this temporary overlay or its backing
images. Defer this small lab-only allocation debt; use a fresh overlay or review
repair before reusing it. It does not change the native observations above.
