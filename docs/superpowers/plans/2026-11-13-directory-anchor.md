# Pinned Directory Selection Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans for this single-task slice; apply superpowers:test-driven-development and a fresh final code review.

**Goal:** Select and pin one explicit directory without symlink traversal or silent pathname rebinding.

**Architecture:** A dormant Rust module owns an O_PATH descriptor obtained using openat2. Checked descriptor metadata supports point-in-time location verification; nothing attaches BPF or changes telemetry.

**Tech Stack:** Existing Rust/libc/thiserror; Linux openat2/statx; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-13-directory-anchor-design.md`

## Global Constraints

- No host privileges, runtime activation, new event ABI or kernel membership claim.
- Absolute clean Unix paths, 4095 bytes maximum; root and all symlinks rejected.
- No weak fallback; private O_PATH/CLOEXEC descriptor, RAII cleanup.
- Userspace statx metadata is not a Btrfs/kernel-superblock identity adapter.

## Review Focus

- Ancestor symlink substitution must fail, not merely final-symlink checks.
- Rename/replacement must not rebind the original handle.
- Non-UTF-8 bytes and NUL/oversize inputs must not be normalized ambiguously.
- Unavailable syscall or metadata must fail, never silently reduce guarantees.
- Descriptor ownership and flags must not leak a read/write capability on exec.

### Task 1: Implement and verify the directory anchor

**Files:** Create `components/ebpf-helper/src/file_scope.rs` and `tests/file_scope.rs`; export from `src/lib.rs`; update `docs/progress.md`.

**Interfaces:** `PinnedDirectory::open(&Path) -> Result<Self, DirectoryScopeError>`;
`metadata(&self) -> Result<DirectoryMetadata, DirectoryScopeError>`;
`verify_location(&self) -> Result<(), DirectoryScopeError>`.
Metadata contains userspace `dev_major`, `dev_minor`, `inode`, `mount_id`.

- [ ] Write real-filesystem tests for clean selection, malformed paths, every-component symlink rejection, non-directory/missing targets, raw byte names, pinned replacement/removal and private descriptor lifecycle/flags.
- [ ] Run focused tests and observe missing-feature RED; for each follow-up behavior keep a separate RED→GREEN cycle.
- [ ] Implement Linux syscall resolution and checked metadata, then point-in-time verification with no path rebinding.
- [ ] Run `cargo test --offline -j1 --manifest-path components/ebpf-helper/Cargo.toml --all-targets`; expected all non-native tests pass with the existing native ignored test unchanged.
- [ ] Run Clippy all-targets `-- -D warnings`, fmt check and `git diff --check`; expected exit 0.
- [ ] Fresh code review of this slice; fix Important/Critical findings with regression RED→GREEN and rerun suite. Report deferred findings and untested native gates.
- [ ] Update progress and commit only scoped files; leave main and remote unchanged.
