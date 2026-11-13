# Pinned directory selection — dormant file-evidence foundation

## Intent and boundary

Implement the selection half of directory scope, not a write-event filter.
A future collector needs an explicitly selected directory that cannot silently
be replaced by another directory at the same pathname. No host BPF attachment,
agent activation, permissions, Event schema, rule, score or response changes.
User delegated ordinary implementation choices; the choices below are engineering
decisions, not separately approved product policies.

## Approaches

- Canonicalize then open: rejected; two lookups permit replacement between them
  and silently follow symlinks.
- Pinned directory descriptor with kernel-enforced path resolution: selected for
  this small slice. It establishes an object without reading file contents.
- Full-path acquisition in the existing write-return hook: not available through
  `bpf_d_path` at `fexit/vfs_write` in upstream Linux 6.8. A separate allowed-hook
  capture plus exact-operation join needs its own native proof; not implemented
  by this directory selector.

Source: [Linux 6.8 bpf_trace.c, allowlist and allowed callback](https://github.com/torvalds/linux/blob/v6.8/kernel/trace/bpf_trace.c#L877-L903).

## Contract

`PinnedDirectory::open(&Path)` accepts an absolute Unix pathname of at most
4095 bytes, with no NUL, empty components, dot/dot-dot components or trailing
slash. Reject `/` and any opened object with the same userspace device/inode
as the caller's filesystem root. Non-UTF-8 names are supported without lossy
conversion. Errors contain categories/OS errors, not input paths.

Open the caller's `/` once as an O_PATH directory, then resolve the relative
suffix using `openat2` with O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW and
RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS. No create/write/read
flags. Every symlink component is rejected, including the final component.
Selection may cross a mount (for example a separately mounted home); this is
not permission to collect across nested mounts later. No fallback to weaker
path resolution if openat2 is unavailable, blocked or errors.

Keep the selected descriptor private, RAII-owned and close-on-exec. Capture
checked `statx(AT_EMPTY_PATH)` userspace device major/minor, inode and mount ID;
require TYPE, INO and MNT_ID in the returned mask and directory mode. These are
descriptor-local metadata, NOT a kernel-superblock file key, filesystem UUID,
Btrfs identity adapter, durable identity or proof of subtree membership.

`metadata()` reads the held object. `verify_location()` reopens the original
path using the same restrictions and compares descriptor metadata. A renamed,
removed, replaced or symlink-substituted original path must fail verification;
it must never rebind the held descriptor. This is a point-in-time check, not a
lock against subsequent rename, namespace/mount changes or privileged tampering.
No containment, actor namespace or BPF attachment authorization follows from it.
Callers must not persist this handle as an across-restart identifier.

## Verification and next gate

Real temporary-directory tests, no sudo/mocks: normal selection and metadata,
no content changes, final/ancestor symlinks, malformed and non-UTF-8 paths,
missing/file targets, rename+replacement, removal, CLOEXEC/O_PATH and descriptor
release. Use exact private fixture cleanup, not recursive user-directory cleanup.
Check all helper targets, Clippy, fmt and whitespace. No new VM/kernel-capture
claim is authorized by these tests.

Next gate remains actual write-to-directory evidence: allowed-hook path capture
and successful-write association, explicit unknown/loss behavior, namespace,
rename/hardlink and nested-mount controls. Neither filename-prefix matching nor
this selector alone satisfies that gate. Btrfs identity remains a separate gate.
