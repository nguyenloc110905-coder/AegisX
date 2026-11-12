# File identity v2 implementation plan

**Spec:** docs/superpowers/specs/2026-11-12-file-identity-design.md
**Goal:** Preserve old raw observations while producing usable ext4-only keys.

1. Add failing adapter tests (same file dedup, distinct incarnation and scope,
   missing UUID/generation, legacy record, unsupported filesystem, invalid scope).
2. Add the internal file_identity module; preserve raw observation vs identity
   availability separation. No external model/policy change.
3. Extend C/Rust metadata to104byte/version2 UUID/driver evidence while accepting exact
   legacy80byte/version1. Test malformed size/version combinations.
4. Run all helper targets, fmt and Clippy; retain existing native proof as a
   historical checkpoint until new bytes have passed native comparison.
5. Record source review and verification limits; commit the bounded source slice
   separately from later native acceptance and production integration.

Review focus: don't count unsupported filesystem observations as files, never
use paths as keys, preserve version1 replay, keep boot/session scopes explicit,
don't claim directory coverage or collision-free identity on every filesystem.

## Execution record

Completed source, full helper verification and native identity/rename/hardlink
comparison; see docs/validation/2026-11-12-ext4-file-identity.md. Review Important:
ext4 magic is shared by ext2/ext3; fixed through a RED-to-GREEN collision test and
checked driver metadata. Ruling: v2 is104bytes with explicit driver/reserved fields,
not the provisional96byte shape; no external consumer or stored v2 data existed.
Cost: future integrations must use the documented104byte contract. File identity
is a separate optional adapter; Btrfs/directory scope and endpoint activation are
not silently added or claimed complete.
