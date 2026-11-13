# Directory selection anchor validation — 2026-11-13

## Result and scope

Implementation commit: `a995ee0`, base `5db3d4b`. The selection half is verified;
write-to-directory filtering is not implemented. Nothing activates this module
in the helper main, agent or installed launcher.

The selected descriptor stays attached to the original directory after rename,
replacement or removal. Reopening the original path during `verify_location`
rejects missing, replaced or symlink-substituted locations. No claim is made
about locking the pathname or preventing a change after the check.

## Executed checks

```sh
cargo test --offline -j1 --manifest-path components/ebpf-helper/Cargo.toml --all-targets
cargo clippy --offline -j1 --manifest-path components/ebpf-helper/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path components/ebpf-helper/Cargo.toml -- --check
git diff --check
```

- Whole helper: **68 passed, 0 failed, 1 existing native test ignored**.
- Clippy, format and whitespace: exit 0.
- New coverage: 8 real-filesystem integration tests and 2 module tests. Includes
  descriptor flags/ownership, checked statx availability, no content changes,
  missing/non-directory targets, malformed/max-length/NUL/non-UTF-8 input,
  ancestor/final symlinks and rename/removal/replacement controls.
- Default temporary fixtures were on tmpfs (`findmnt -T /tmp`). Re-ran the 8
  integration tests with TMPDIR set to a fresh private directory under this
  worktree: `findmnt` reported **btrfs**, **8/8 passed**. The private parent was
  removed with rmdir after all test-owned fixtures had been cleaned up.
- Test-first checkpoints were compiler RED (missing module, then missing checked
  metadata validator), followed by GREEN. Do not misreport these as reproduced
  production vulnerabilities or assertion-level defect reproductions.

A fresh read-only reviewer inspected `5db3d4b..a995ee0`, independently reran the
full helper suite (68 passed, same ignored native test), and found no concrete
Critical/Important/Minor issues. Review applies only to the dormant selector.

## Review boundaries and engineering rulings

- Native BPF/verifier/attachment: deferred; this slice changes no BPF program and
  did not boot the VM. Cost if wrongly inferred: nonexistent capture coverage.
- Kernel/seccomp denying openat2/statx: source fails on errors with no weaker
  retry; actual denied-syscall environments were not exercised. Cost: selection
  unavailable, not a permitted weaker selection.
- Mount namespaces/chroot/mount changes and privileged bind-root aliases:
  no containment/authorization guarantee; ordinary descriptor metadata only.
  Privileged fixtures were not run. Cost if misused: wrong policy scope.
- Concurrent rename after verification: the check is point-in-time only; callers
  must not use it as a lock. Cost if misused: stale pathname assumptions.
- Directory membership and Btrfs kernel identity: explicitly still unimplemented;
  successful descriptor selection on Btrfs does not implement either. Cost if
  conflated: wrong file counts/filtering and misleading detections.
- Production collector/ransomware readiness: not established. Normal process
  realtime remains untouched. No new malware rule, score or blocking action.

API/agent/PostgreSQL suites were not rerun: no code in those packages or their
event/persistence contracts changed. No host sudo, capability changes, host BPF
attachment, user-file scans, remote push or main merge occurred.

## Next engineering gate

Upstream Linux 6.8 permits bpf_d_path at selected hooks, not vfs_write:
[allowlist and allowed callback](https://github.com/torvalds/linux/blob/v6.8/kernel/trace/bpf_trace.c#L877-L903).
The synchronous write path calls a permission check before executing the write:
[vfs_write](https://github.com/torvalds/linux/blob/v6.8/fs/read_write.c#L537-L564),
[rw_verify_area](https://github.com/torvalds/linux/blob/v6.8/fs/read_write.c#L335-L361).
This suggests a bounded allowed-hook capture plus exact-operation return join,
but it is **not native proof** that such a program loads or that directory
membership is stable across rename/namespace changes. Prove it in the disposable
VM with successful/failed writes, outside-scope controls and explicit unknown/loss
cases before adding any ransomware predicate or endpoint activation.
