# File identity v2: ext4 adapter, no endpoint activation

Engineering choice under the approved behavioral-detection work: add filesystem
adapters rather than declaring the old inode/superblock tuple universally unique.
Path names are observations, not identity; rename/hardlinks must not inflate a
future distinct-file counter. No directory watcher, new permissions, production
Event or detection/scoring policy is introduced by this slice.

## Contract

Keep the legacy80byte/version1 decoder. New producer uses104bytes/version2: the
same80byte prefix,16byte `super_block.s_uuid`, checked filesystem driver ID and
zero reserved32bits. Driver ID0 means unknown,1 exact kernel driver name `ext4`,
2 other. Both ABI shapes are explicit; the provisional96byte shape was never
committed or accepted natively and is rejected.
An available scalar record may have no usable file identity. Never retrofit UUIDs
into old evidence or promote unsupported metadata into an identity.

First adapter is the ext4 driver only (driver1 AND magic0xef53). Magic alone also
matches ext2/ext3 and is not a filesystem-type proof. The driver name comes from
checked `s_type->name` reads; an exact NUL-terminated match is required, not a
truncated prefix. This names the mounted driver, not every on-disk feature.
Key is boot ID, collector session ID,
kernel superblock device major/minor, filesystem UUID, inode and inode generation.
Require nonnil boot/session IDs, checked version2 UUID, nonzero UUID/generation
and a valid regular-file record. Missing driver evidence is unavailable.
Generation0 is conservative unavailable, not
proof that the file is bad. Keys are only comparable within the same boot/session
and device scope. They are handle-like evidence, not a cryptographic guarantee
against cloned filesystems, generation wrap or an adversarial privileged kernel.
No joins across restarts, durable response targets or allowlisting are authorized.

Btrfs and all other magic values return explicit unsupported identity. They may
still yield raw kernel-context observations; they must not become distinct-file
counts. Do not inspect private Btrfs structures or conflate s_dev with fstat.dev.
Normal process realtime remains unchanged. Session-bound identity is not yet
directory scope: active collector remains explicitly process-incarnation-scoped.

## Verification

Test-first UUID/layout/legacy-decoder and adapter validation tests; verify key
deduplication and generation/inode/session separation, unsupported Btrfs and empty
metadata. Rebuild BPF/Rust and run whole helper suite/Clippy/fmt. Before claiming
native identity support, compare generated UUID with an independent VM filesystem
oracle and perform real rename/hardlink and separate-file controls on ext4.
No host activation or ransomware verdict is justified by these unit tests.
