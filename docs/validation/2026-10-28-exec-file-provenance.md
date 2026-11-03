# Exec file provenance: native pipeline and release gates

**Update2026-11-03:** the formerly pending authorized installer gate is now passed;
see [actual CLI/sudo/PAM acceptance](2026-11-03-provenance-installer-acceptance.md).
Statements below about an unverified installation gate describe the earlier
checkpoint, not the current bounded-foundation result. No daily-host activation.

Observed: **2026-11-01**. Filename follows the approved 2026-10-28 plan.
Status: native foundation verification implemented; **release acceptance remains
gated**, not whole-feature completion or permission to activate the daily host.

## Fixed artifacts and environments

Release helper SHA256:
`5b063efb36053839b1532c7b18a174cde83ae8c7a8f347c8ccbe4e7cd98dff84`.
Identical bytes ran on Fedora44/Btrfs/kernel6.19.10 and Ubuntu24.04/ext4/kernel6.8.
SSH host keys, recorded machine IDs and protected VM authorization were checked.
Only the owned overlays were writable. Test helper files were root-owned with
exactly CAP_BPF,CAP_PERFMON; Python and agent ran as UID1000, not root. Attach-time
capabilities were checked dropped and NoNewPrivs set. No malware/exploit used.

Native script: `scripts/validate-exec-provenance-safely.py`. It refuses host/root
Python, wrong/ambiguous VM authorization, unsafe helpers/caps, invalid fixture
budgets, reused/nonprivate report paths, missing pipeline proof, stale timestamps
or mismatched run IDs/helper hashes. Its35 new tests were RED before implementation;
39 now pass including pre-execution unsafe-helper and wrong-capability refusals. Reports are local
test artifacts, not remote attestation or production endpoint trust.

## Native evidence

Four complete pipeline runs: each distro with credential capture independently
off and on. Each run checked12 fixture cases and15 successful exec observations:
ELF, immediate exit, repeated same-PID exec, `/proc/self/fd`, unlinked held FD,
FD-based execveat/fexecve (linked and unlinked), shebang, explicit interpreter,
symlink, hardlink and a failed exec after a successful shell exec. Failed exec
adds no successful observation. Shebang captures the interpreter's final file,
not script content. FD-based execveat produced the kernel's `/dev/fd/N` filename;
no empty filename was fabricated. Other genuinely missing/empty filename variants
retain the historical limitation, not a new provenance guarantee.

Before exec the test held file descriptors and independently recorded mount-ID /
mountinfo kernel device, fstatfs magic and fstat inode/type/link count. Every
metadata scalar was compared exactly. Userspace device was reported separately:
Fedora kernel0:32 versus fstat0:35; Ubuntu kernel253:1 versus fstat253:1. Unlinked
fixtures had link_count0; it is not a malware verdict or proof of fileless origin.

All60 selected exec Events were committed to the real SQLite journal before helper
ACK, reopened exactly, survived an actual refused HTTP connection, and replayed
idempotently locally and via the isolated HTTP API. Separate read-only PostgreSQL17
and actual operator-query audits matched all nested metadata and CLI scope notes.
Each run retained exactly4 existing EXEC_FD_PATH low/10 matches and zero Candidates
or Incidents; no rule/score/Incident behavior changed. No token was retained in a
report or committed log.

Actual PID reuse passed on both guests under a bounded4096 sequential-child
fixture. Root-admin temporarily set only the disposable guest PID allocator to1024;
the Python test remained UID1000. A trap restored4194304, independently checked
before shutdown. Same PID, different process-start timestamps and Event UUIDs were
preserved in real SQLite across reopen, with exact ELF context and zero loss.
Fedora final run observed reuse after674 attempts; Ubuntu after662 attempts.
This is not a claim about allocator behavior on arbitrary hosts.

## Fault and capacity tests

Two explicitly separate native test builds, never product install candidates:

- Partial read fault SHA:
  `133953396bdf13e1fc11bbe597aa59df57f3071481edd7229b6cb3e71b824794`.
  Final metadata read gets real EFAULT after previous local reads. Valid exec
  persists as unknown/read_failure, with no partial or zero-filled scalar identity.
- Optional-object load fault SHA:
  `5ec168bbe164597833cfa66742a79145d50ad56c67d9a7192b4840b88aec3ed7`.
  Actual libbpf rejects an intentionally invalid optional ELF; untouched legacy
  lifecycle is selected before attach. One exec only, unavailable metadata,
  attempted0. This is not another kernel's absent-BTF-field compatibility proof.

All8 distro × fault × credential combinations passed, including actual journal
reopen, dropped capabilities and zero ring loss. Reproducible source patches and
build precautions: `components/ebpf-helper/tests/provenance-faults/README.md`.
An initial shared Cargo target reused stale test bytes; hashes caught it before
native execution. Separate absolute target directories produced distinct artifacts.

Finite saturation test:1MiB ring,2500 sequential harmless children, at most one
workload child alive. SIGSTOP applied only to its owned, already-unprivileged
helper, always resumed on failure. Both VMs reported4826 lost **records**, rather
than claiming complete coverage.891 fixture exec PIDs were observed; this is not
2500 complete traces. Production journal-failure/no-ACK, quota and replay tests
remain independently covered by the agent suite.

Measured128 sequential execs with active reading, same release bytes:

| Guest | Provenance off | On | Loss |
|---|---:|---:|---:|
| Fedora |0.1582s|0.1627s|0|
| Ubuntu |0.1265s|0.1454s|0|

Both modes observed128/128 fixture exec PIDs. One noisy VM sample per mode is not
a benchmark, general throughput promise, or malware-detection measurement.

## Verification and test-harness corrections

- API/PostgreSQL:486passed,1 explicit private credential-native-report skip.
- Agent:401passed,5 explicit native opt-in skips on the daily host. The four new
  provenance-native cases were separately executed above; the older credential
  fixture belongs to its prior acceptance report and was not silently rerun here.
- Launcher:255passed. Rust:43passed,1 explicitly ignored native feasibility test;
  this run's helper/agent proofs are distinct from that historical Task2 test.
- Ruff check/format, strict mypy63API/31agent/14launcher, Rustfmt/Clippy, foundation,
  Podman Compose validation and scoped whitespace checks pass.
- Separate empty migration DB: upgrade0001→0008, current/heads0008, no schema drift,
  downgrade0008→0007→0008 pass. No new migration or evidence backfill.
- First full API run reused native-acceptance DB:4 incompatible-check fixture
  setups failed because native rows already satisfied the real nonnegative check
  and could not satisfy its deliberately inverted test check. Stopped that run;
  a new suite-only DB was migrated and all486 tests passed. No assertion was weakened.
- First PID test invocation inherited /root and pytest teardown lacked permission;
  reran from the owned test directory. Ubuntu then exposed stale buffered HEALTH
  being mistaken for completed drain. The fixture now requires both target execs
  before completion; final native runs pass without changing product semantics.

## Cleanup, boundaries and remaining gate

Both guest PID limits were restored; capabilities removed from all3 test helper
files per guest; both VMs powered off with serial power-down evidence. Isolated
HTTP API stopped. No daily-host helper, service, .env, receipt, privileges or
development DB was changed. Daily helper SHA remains
`31e139de08cd8c83a51d21066ca069c112ead8688bc198f4086b89cf86c3f2d2`.

**Not release-ready:** full CLI→sudo/PAM install acceptance remains unverified:
the lab account lacks preexisting sudo authorization. Root-admin staging, real
receipt consumption, unit rollback and native helper proof are separate evidence;
none substitutes for that OS-authenticated product workflow. No sudoers/group/
security-policy workaround was made. A separately authorized suitable install
environment is needed; daily-host activation still needs its own explicit consent.

## Fresh review and repair, 2026-11-03

Independent review of dcb7a79..0417221 found no Critical issue, one Important/P2
issue and no deferred minor: coordinator cached active provenance after session
failure while CLI could report polling fallback plus "exec context active".
The reviewer independently ran352 focused tests, without privileged helpers or
external/development database access. Documentation-only8a92ae8 did not alter
reviewed code. Native measurements were inspected, not independently rerun by
the reviewer; do not count that as a second native acceptance.

One fix pass invalidates session-scoped provenance before awaited session cleanup
and at source shutdown (also covers startup failure before the session loop).
Ended-session counters are not presented as current capture. No new wire/status
enum or fabricated unavailable reason is introduced; stored Event metadata remains
unchanged. Fresh sessions initialize new counters from their own HELLO/HEALTH.

Six correctly constructed regression cases were observed RED on the original
code then GREEN: protocol/disconnect/storage failure through repeated failed
restarts and fresh recovery; credential-gap startup failure; clean shutdown and
cancellation. Tests check real SQLite authoritative evidence survives and runtime
heartbeats omit the ended session's object. The first draft had an invalid fixture
timestamp and asserted FakeSource cleanup on a raw OSError path; those test-only
construction errors were corrected before the recorded RED→GREEN proof.

Final full agent407passed/5declared native opt-ins; launcher255passed; API486passed/
1private credential-report skip; Rust43passed/1native ignore. Ruff/format, strict
types, Clippy/foundation/Compose/whitespace pass. November3 reran agent/launcher
and touched-component static checks; native results above remain November1.

Review boundaries retained: generic filesystem/absent-field compatibility is not
claimed; script origin/content/full-chain trust and automatic backend negotiation
stay out of scope. Exception rollback is not proof of whole-install power-loss
atomicity or resistance to hostile root. No reachable new failure was established
for malformed out-of-band stored identities or encoder callers outside validated
boundaries. Unchanged legacy empty-filename/lifecycle/credential behavior is not
redesigned here. These are limits, not silently accepted guarantees.

Task6 must not be marked complete, merged or described as installed/activated
merely because these native pipeline, review and unit checks pass. The full
OS-authenticated product installation remains unverified. In particular `sudo -n`
refusal alone proves noninteractive authentication is unavailable, not the exact
sudo policy; no password, group or policy is changed to manufacture a pass.

Read-only authorization inventory on November3 found no other `fedora`/`ubuntu`
user in the two guests. Fedora's root-admin `sudo -l -U aegisxlab` explicitly
reported that the lab user is not allowed to run sudo; wheel was empty. Ubuntu's
sudo group was empty and ordinary-user `sudo -n -l` required a password (not an
exact policy verdict). No account/password/group/policy was changed. Guests were
powered off again after inventory; test helper capabilities remained absent.
