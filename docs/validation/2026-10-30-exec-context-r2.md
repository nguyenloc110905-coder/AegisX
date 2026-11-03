# Exec kernel context R2 — Task2 feasibility acceptance

Date: 2026-10-30. Feature branch only; no main/daily-host activation. The R1
[failed native gate](2026-10-29-exec-provenance-native-gate.md) is retained as
historical evidence. User delegated the preferred repair; spec/plan R2 committed
separately as `f21e334`, fresh builder check found no unanswered material question.

## Evidence contract repaired

New native metadata is version2, identity_scope `kernel_inode_superblock`, with
checked `filesystem_magic`. Device numbers describe `i_sb.s_dev`, inode describes
`i_ino`; neither is a portable userspace file identity or content trust. Btrfs
subvolume ambiguity is explicit. No joins, allowlists, scores or response targets
are derived from this tuple. No filesystem-private traversal or additional caps.

API keeps v1 unchanged and rejects attaching v2 fields to v1, including null.
Replays do not upgrade historical evidence. Event schema remains1, database head
0008; metadata stays JSON. Native384byte extension now uses version2, magic at
offset40, reserved48..63 zero; original320byte lifecycle ABI/source stays intact.

## Independent native comparison

Before exec, the test retains an executable/interpreter FD, reads its fdinfo mount
ID and unique matching mountinfo entry for the kernel superblock device, fstatfs
for magic and fstat for the controlled fixture's inode/type/link count. Missing,
malformed or ambiguous oracle data fails the test. Userspace fstat device is
reported separately. No per-filesystem assertion skip. `/proc` is used only by
this pre-exec test oracle, not later production enrichment.

Same native test bytes on both guests, SHA256:
`18eec64d7ca9d0d6b67e713757641d96f55039f5bc09e2e5889f411e73a6a14d`.
This is the opt-in test executable, not acceptance of the shipped helper/agent.

| Guest | Kernel device | Userspace device | Magic | Result |
| --- | --- | --- | --- | --- |
| Fedora44 / Btrfs / kernel6.19.10 | 0:32 | 0:34 | 0x9123683e | 2 expected execs pass |
| Ubuntu24.04 / ext4 / kernel6.8.0-147 | 253:1 | 253:1 | 0xef53 | 2 expected execs pass |

Each verified ordinary ELF and shebang interpreter metadata, scope/version, all
scalars, unchanged reported executable path, no duplicate target exec and reported
loss0. Shebang metadata refers to the interpreter, not script. No inference that
either file is benign, trusted or malicious. No universal coverage claim.

Guests used dedicated copy-on-write overlays, no writable backing-image or host
share, loopback-only pinned-key SSH, explicit root-owned VM authorization. Test
ran as UID1000 with only CAP_BPF,CAP_PERFMON on a root-owned executable; capabilities
dropped after attachment. Test caps removed and guests powered off after proof.

## Tests and checks

- API R2 RED7failed/24passed; corrected focused115passed on SQLite and real
  PostgreSQL, including unsigned64 magic/inode and v1 replay preservation.
- Full API/PostgreSQL441passed/1private native credential report skip. The skipped
  report is unrelated to this native proof, not counted as passed.
- Rust ABI RED3failed/2passed and missing oracle utility RED before implementation.
  Final Rust39passed/1opt-in native ignored; ignored test executed successfully
  separately in both owned guests. Host suite alone is not native acceptance.
- Rust fmt/clippy, API Ruff check/format and strict mypy62source files pass.
- Fresh independent R2 code review found no Critical/Important/Minor findings.
  Reviewer did not rerun native/DB tests; actual results above were verified by
  the executor. Alembic drift check remains clean, no migration needed.

## Limits / rulings

Available means scalar capture succeeded, not unique identity. Kept ABI wrapper
rather than changing legacy repr(C). Kept v1 without inferred v2 context. Replaced
the invalid universal-fstat oracle with independent kernel-context ground truth;
the R1 mismatch is still visible, not hidden. Test-only parser helpers are bounded.

Review set AGXR3/agent/consent/CLI/deployment and generic overlay/container/mount
races aside: they remain pending/unverified, not covered by this acceptance.
Ubuntu native was pending at review time and subsequently passed with identical
bytes. No deferred review minor. Task2's basic feasibility gate is now satisfied;
Tasks3..6 and full native loss/fault/overload/pipeline release acceptance remain.
