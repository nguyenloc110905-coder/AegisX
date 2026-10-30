# Exec File Provenance Task2 — failed native feasibility gate

Date: 2026-10-29. Branch: `feature/exec-file-provenance`. Task1 API acceptance
remains valid. Task2 is a prototype, NOT complete or approved for release.

Historical checkpoint: R2 subsequently corrected the contract and passed the
basic two-VM gate on2026-10-30; see [R2 proof](2026-10-30-exec-context-r2.md).
The failed assertions/results below are deliberately retained unchanged.

## Implemented prototype

- Separate CO-RE object with checked `linux_binprm.file` / inode / superblock
  reads; lifecycle Event semantics and original BPF source remain untouched.
- 384-byte enriched record, exact 320-byte legacy prefix, checked version/state/
  reason/type/range/reserved bytes. Unknown reads preserve lifecycle with no
  partially published scalar metadata.
- Rust wrapper keeps the existing repr(C) ABI exactly320bytes. A requested
  enriched-object load failure falls back before attachment; attach failure is
  fatal with partial-link cleanup and no second hook set. Opt-out stays legacy.
- No v3 transport, agent enablement, receipt change, rules or response code yet.
  The production helper main still selects the legacy path; native feasibility
  used a separately identified opt-in Rust test executable, not release acceptance.

## Verification and actual failure

Rust baseline29passed. New ABI tests first failed for the missing contract; the
native test first failed to compile for the missing collector entry point. Final
ordinary Rust suite37passed/1native test ignored; BPF compilation, rustfmt and
clippy with warnings denied pass. The ignored test was then executed explicitly
in the VM, and **failed**, twice. Ordinary green tests are not native acceptance.

An isolated copy-on-write overlay of the previously authorized disposable Fedora
VM was booted as ordinary host user with QEMU/KVM, no host share, SSH bound only
127.0.0.1:22281 and pinned existing host key. Guest kernel6.19.10-300.fc44.x86_64;
machine ID2093e92eba0c4937af6d20604a47828a. A separate root-owned purpose marker
authorizes this proof. Test binary was installed root-owned with exactly
CAP_BPF,CAP_PERFMON and invoked as guest UID1000, dropping capabilities after
attachment. No root Rust/Python application or host privilege-escalation fixture.

The retained `/usr/bin/true` FD and collected exec matched inode4031 and device
major0. Device minor comparison failed at `tests/provenance_native.rs`:

```text
collector device minor: 32
retained-FD fstat device minor: 34
findmnt: btrfs 0:32 /dev/vda3[/root]
stat: device=34 inode=4031 links=1
statfs: filesystem=btrfs magic=9123683e
```

The harness also launched the shebang fixture, but its evidence was not validated
because the earlier ELF assertion aborted. Do not claim shebang acceptance, zero
loss, Ubuntu portability, overload behavior or a complete native pipeline here.
No assertion was removed and no alternative filesystem substituted to hide this.

## Root-cause evidence and design conflict

The collector reads kernel `inode.i_sb.s_dev`. Userspace `fstat` can expose a
filesystem-specific device identity. The observed Btrfs subvolume is a concrete
counterexample to the spec's universal fstat-device equality assumption, not a
byte-order or kernel-major/minor encoding error. Linux Btrfs getattr uses the
root's anonymous device number for stat, consistent with the VM observation:
[upstream Btrfs inode implementation](https://linux.googlesource.com/linux/kernel/git/torvalds/linux/+/94426e4201fbb1c5ea4a697eb62a8b7cd7dfccbf/fs/btrfs/inode.c).
That reference supports the mechanism; it is not a claim that the inspected
upstream commit is the exact Fedora build source.

`s_dev + i_ino` also lacks a Btrfs subvolume discriminator. It must not become a
portable file identity or be used to select a future block target. The approved
spec warns about reuse/mount limitations, but its required retained-fstat device
oracle is inconsistent with this native result. Silently weakening that oracle or
renaming/reinterpreting persisted fields would change the reviewed evidence contract.

## Required review before continuing

Recommended revision, not implemented: explicitly label these as kernel
superblock/inode observations, separate them from userspace file identity and
content trust, and define per-filesystem comparison limits and acceptance oracles.
Any extra namespace/subvolume discriminator or conservative unavailable state
must have a specified schema/ABI meaning before implementation. Do not add private
Btrfs-layout traversal, another hook or capabilities just to pass the test.

The native gate requires stopping for this material evidence-semantics decision.
Tasks3..6 remain pending. No whole-foundation or malware-accuracy claim.

## Cleanup / retained evidence

VM test-binary capabilities were removed and the new VM powered off; its dedicated
overlay/logs are retained for reproduction under
`~/.local/state/aegisx-lab/exec-provenance-20261029/`. The backing guest image was
not booted writable. Logs of both failures, the ABI RED/GREEN and static checks
remain in this plan's ignored `.superpowers/sdd/` workspace. No daily-host helper,
service, receipt, `.env`, database or security settings were changed. No merge or
main push is permitted on the strength of the current prototype.
