# File identity v2: ext4-driver native proof

Date2026-11-12. Dormant helper library only; no endpoint rollout or new rule.
This extends the [v1 native checkpoint](2026-11-12-file-write-native-feasibility.md)
rather than reinterpreting its historical executable or results.

## What changed

- Explicit wire ABI104bytes/version2: unchanged80byte prefix plus UUID16,
  filesystem driver ID32 and zero reserved32. Exact80byte/version1 remains
  decodable with no invented UUID/driver, and cannot become a file key.
- Checked kernel `s_uuid` and `s_type->name`. Driver ID1 requires exact `ext4`,
  not a truncated prefix;0 unknown,2 other. Magic alone is insufficient because
  ext2/ext3/ext4 all use0xef53. Driver identity names the mounted implementation,
  not every underlying filesystem feature or a malware verdict.
- Internal `ext4_file_key` requires valid metadata, exact ext4 driver AND magic,
  nonzero UUID/generation and explicit nonnil boot/session scope. Key includes
  boot, collector session, superblock device, filesystem UUID, inode/generation.
  No path, byte count or process identity is used to distinguish the file itself.
- Btrfs/other drivers and legacy/missing metadata return explicit unavailability.
  Raw write observations remain separate from file-key availability. No external
  Event schema, rule, database, score, policy or helper protocol was added.

These session-bound handle-like keys are not collision-free or cryptographic.
Generation wrap, cloned identifiers, mount/device lifetimes and privileged kernel
tampering remain limitations. No durable allowlist, response target, cross-session
join or general filesystem identity is authorized by this adapter.

## Native proof

New private overlay:
`~/.local/state/aegisx-lab/file-identity-20261112-F6sEk5/guest.qcow2`, backed by the
stopped original low-memory lab image read-only, NOT the previous overlay with
leaked clusters. No host share; restricted user network, pinned-key loopback SSH.
Same owned Ubuntu24.04.5/kernel6.8.0-147-generic VM identity
1740693dab334ff094e54c9e98c0a8b3, mounted ext4. Guest768MiB/1vCPU; host cgroup
MemoryMax1GiB, MemoryHigh900MiB, swap0, CPUQuota75%, TasksMax128, core dumps0.
Memory available before boot was2,974,480KiB; observed cgroup peak783,106,048bytes.

Final executable SHA256:
`73f023a975d54a53a9e1ebc28b551fba256a5f2ad4e1e4214ba3ebe3daa0d9c3`.
Independent VM `findmnt -n -o UUID -T /tmp` and root `blkid -s UUID -o value
/dev/vda1` both returned `59134bd0-a76f-4ea0-8e4a-770b2e1eafc2`; captured UUID bytes
matched that value. Root-owned oracle source must equal the embedded fixture.
Guarded single-thread program runs UID/EUID1000, loads with only CAP_BPF and
CAP_PERFMON, then drops active capabilities and sets NoNewPrivs before GO.
Effective/permitted/inheritable/ambient0 are checked; bounding set is not cleared.

All three modes ran with the same final executable bytes, exit0:

| Mode | Observations | Native result |
|---|---|---|
| `--native` | Original seven-operation fixture | Exactly2 records, byte counts4/8; read_errors0/ring_lost0 |
| `--native-pressure` | 1100 one-byte regular-file writes |1024records, selected1101, suppressed77; read_errors0/ring_lost0 |
| `--native-identity` | Write8, rename, same-FD write4, hardlink write2, separate-file write1 |4records, exactly2 file keys; renamed/hardlinked object has1key |

Identity mode also checks all record scopes, controlled file inode, ext4 magic,
version2 and the independent UUID. Actual hardlink inode/link count and file sizes
are checked in the unprivileged child; scratch removal succeeds. There is no
path-only deduplication or post-filter silently discarding unexpected records.
Selected5 vs produced4 in identity mode includes the final stdout pipe call.
Likewise pressure suppression77 is76 excess regular-file writes plus1stdout
call, not77 proven missed file mutations. Admission precedes regular-file filter.

To reproduce, follow the VM-only staging/marker/minimal-capability procedure in
the previous checkpoint, using the new executable and a fresh identified VM.
Inside the authorized guest as its ordinary user:

```bash
timeout 35s env AEGISX_FILE_WRITE_VM_ID=1740693dab334ff094e54c9e98c0a8b3 AEGISX_FILE_WRITE_FILESYSTEM_UUID=59134bd0-a76f-4ea0-8e4a-770b2e1eafc2 /opt/aegisx-file-write-lab/file-writes-native --native-identity
```

The filesystem UUID must come from an independent oracle for that guest's actual
fixture filesystem, not copied blindly or derived from the collector under test.
The temporary file capabilities were removed/absence verified; VM powered off,
host unit inactive and port58224 closed after proof. Retain the overlay privately.
Post-shutdown `qemu-img check --output=json` exited0 with check-errors0 and no
leaked clusters reported for this new overlay; the older overlay was not repaired.

## Tests and review

- Test-first adapter:3 initial assertion failures; version2 decoder failed before
  implementation. Independent reviewer found magic-only ext4 gating unsound.
  Reproduced the ext2/ext3 collision as a failing test, added checked driver
  evidence and corrected the still-uncommitted ABI from96 to104bytes. No96byte
  version was persisted or accepted natively. Fixed the minor explicit legacy
  zero-UUID/driver replay assertion too.
- Full helper `cargo test --offline -j1 --all-targets`:58passed,1 existing unrelated
  exec provenance native test ignored. Clippy all-targets `-D warnings`, cargo fmt
  and Git whitespace pass. Python oracle suite3passed. Native modes are additional
  actual VM executions, not included as synthetic Rust-suite passes.
- Reviewer independently ran the pre-fix focused11tests but did not run VM tests;
  the failing collision regression, corrected full suite and final VM comparison
  were executed by the implementer. No second review/native portability claim.
- API/agent/PostgreSQL suites not rerun; those applications are unchanged.

## Still not implemented/verified

Directory scope/path attribution remains unresolved: only explicit process
incarnation scope exists. No production agent integration, realtime file enrollment,
consent change, journal transport, ransomware rule, scoring or response. This host's
Btrfs is explicitly NOT supported by the identity adapter; normal process realtime
is unchanged. Btrfs driver rejection is unit-tested, not a native Btrfs rollout.

Actual inode reuse, generation-wrap behavior, mount/device reuse, concurrent
writers and exec/thread races, fault injection, real ring saturation and broader
kernel/filesystem compatibility remain unverified. Renames/hardlinks tested here
do not prove coverage of all rename or mutation operations. File capture still
covers only positive synchronous `vfs_write` completions, not writev/mmap/truncate.
There is no encryption proof, malware attribution, risk change or blocking.
