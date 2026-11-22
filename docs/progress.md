# Progress

## Bắt argv trong kernel tại exec — đóng cửa sổ đua, 2026-11-22

Thêm khả năng đọc **argv ngay trong chương trình eBPF** tại `sched_process_exec` (từ
`mm->arg_start..arg_end` của tiến trình mới — đúng vùng `/proc/pid/cmdline`), gửi kèm sự
kiện exec qua helper→agent→API→PostgreSQL. argv không còn phụ thuộc đọc `/proc` sau đó.

- [ĐÃ COMMIT] `c91f76d` (tính năng), `35f9b56` (nối exec-trigger userspace + đo độ trễ).
  ABI record 320→584 byte (`cmdline_len` + `cmdline[256]`), enriched 384→648.
- [ĐANG BẬT/CHẠY THẬT] Đã build helper, nạp eBPF bằng root (`realtime-enable`), agent
  **Enhanced realtime healthy**. KHÔNG chạy mã độc thật. Auto-chặn VẪN TẮT.
- [ĐÃ TEST] Rust `cargo test`/clippy/fmt pass; agent **447 passed/5 native skip**; API
  **1069 passed/79 skip**; Ruff agent+API sạch.
- [ĐÃ ĐO — eBPF thật, benign, PostgreSQL xác minh] **Tỉ lệ bắt argv = 100% (1000/1000)**,
  Wilson 95% [0,996; 1,000], đồng đều từ `/bin/echo` vài µs tới `bash` 200ms. Số thô:
  [docs/validation/data/2026-11-22-kernel-argv-capture.json](validation/data/2026-11-22-kernel-argv-capture.json);
  bàn luận: [kernel-argv-capture](validation/2026-11-22-kernel-argv-capture.md).

**Đính chính trung thực:** cách userspace (đọc `/proc` khi eBPF báo exec) **không đóng**
được cửa sổ đua — độ trễ pipeline trung vị **~275 ms**, ~91% tiến trình ngắn đã thoát
trước khi đọc kịp. Vì vậy mới chuyển sang bắt trong kernel. Ghi rõ ở
[exec-trigger-capture](exec-trigger-capture.md).

**Ranh giới (chưa làm):** 100% là tỉ lệ *bắt argv*, **chưa phải recall phát hiện** — luật
vẫn tiêu thụ `command_line_observed` (đường chụp), chưa đọc `exec_observed.command_line`.
Detector đo lại (đường chụp, N=100): reverse shell recall **0,954** [0,914; 0,975], FP
**0/700**; tiến trình ngắn recall **0,74–0,83** (chỗ yếu mà argv kernel vá). Bước kế: nối
luật đọc argv kernel rồi đo lại recall/FP đầu-cuối, mới cân nhắc auto-chặn.

## Behavior Detection v2 — verified feature branch, 2026-11-14

Implemented 14 new command-behavior rules, complete bounded snapshot command
evidence, repeat-resistant dimension scoring and strong-command Incident promotion.
New default registry has 20 rules. New policy is OPEN/UNDETERMINED and does not
confirm malware or execute response. Existing eBPF lifecycle remains unchanged;
new command matching is snapshot-based and can miss short-lived commands.

Fresh full verification: API **854 passed/1 private-native-report skip**, including
real PostgreSQL; agent **436 passed/5 native opt-in skips**; launcher **255 passed/1
native installer skip**; safe fixture cleanup tests **3 passed**. API/agent Ruff
check/format and strict mypy pass (69/32 source files); fixture Ruff/format pass.
Alembic current/heads both0008, existing migrations upgrade cleanly; Compose config
and Git whitespace checks pass. No schema migration or daily database cleanup.

Native safe Bash/Python commands traversed real psutil collection, SQLite journal,
HTTP and dedicated PostgreSQL: Incident **100/95**, benign sleep **0 matches**;
unchanged second snapshot emits0. Both owned shell groups were cleaned up. Separate
PostgreSQL tests verify replay idempotency and evidence surviving Incident failure.
Independent review found/fixed stderr-only/quoted-FD redirect false positives,
malformed dd controls and strict policy schema reuse; cache-write failure now
preserves journal evidence and permits retry. No outstanding Critical/Important
review findings. This verifies this bounded pack, not all malware families.

Changes are on `feature/behavior-detection-v2` based on root branch
`spike/dropper-file-write-host`/a65f3a8. Daily service/checkout are not replaced;
Git integration awaits user choice. No push or automatic merge into main.

[Rules, score formula, limits and safe demo](behavior-detection-v2.md).
[Exact acceptance record](validation/2026-11-14-behavior-detection-v2.md).

## Readable detection feedback — source slice, 2026-11-09

Default `status`/`watch`, `detections` and `show detection` now render bounded
Vietnamese operator text from the existing projection. Status preserves the exact
local runtime summary and distinguishes device, active Incident and 24-hour signal
counts. Six current rules explain their observed facts in plain Vietnamese first,
then technical qualifiers and limits; unknown rules use a generic fallback.
Read-only next steps open source Events to compare with expected activity.
Detection points are labelled contribution, with exact
Detection/Event UUID commands, pagination and empty-query limits. Missing fields
remain unknown; zero matches or Incidents never assert safety. Terminal control
characters, including newline, ESC and bidi/format controls, are escaped.

The JSON early branch, query paths, scores, policy, schemas and exit codes are
unchanged. Real SQLite subprocess regression verifies readable text, raw JSON
reason/escaping/order, missing Detection exit 4 and status/watch. Fresh target-source
focused suite: 54 passed/2 PostgreSQL skips; full API: 507 passed/77 skips
(76 PostgreSQL-dependent, one also requiring a private native VM acceptance report).
API-wide Ruff check/format and strict mypy on 65 source files pass. Reused interpreter
tests use absolute target PYTHONPATH because subprocesses change cwd. No PostgreSQL
acceptance, host activation or native capture was performed. This closes only the
approved feedback slice, not the broader detection roadmap or malware coverage.

## Malware detection focus — agreed direction, 2026-11-09

User selected research-backed behavioral detection as the primary product priority:
research 50–100 Linux families/variants and build several dozen meaningful rules in
bounded packs, not a promise of complete family coverage. First design candidate is
destructive multi-file activity consistent with ransomware. Required delivery gate:
research → evidence → rule → safe native VM test + benign controls → persisted
readback → understandable explanation. Unrelated platform work is out of scope.

[Scope, completion criteria and current gaps](malware-behavior-coverage.md).
This checkpoint records direction only: initial research has four representative
rows; main still has six contextual default rules. No new detection or privileged
collector is claimed. Architectural/consent boundaries remain unchanged. The older
entries below are historical checkpoints, not a replacement for this priority.

## Zero-link execution — final single-rule integration, 2026-11-06

Closed one previously accepted detection slice before human-confirmed CLI response work.
`EXEC_ZERO_LINK_FILE` requires strict available v2 regular final-file evidence/link_count0 and
complete kernel identity; low/10, exact Event reference, no malware or deletion-intent verdict.
No sequence strategy, new collector/permission, migration, Incident policy or historical rescore.

Fresh dedicated PostgreSQL/API545passed/1private native-report skip; agent418/5native opt-in skips;
launcher255/1native opt-in skip. All three Ruff/format/strict types pass. Independent review found
no issues and independently verified204 execution/provenance tests. Existing November4 native
Ubuntu linked/unlinked FD/execveat controls were re-read from PostgreSQL today: positive1each,
linked0each; low/10/source references exact. No fresh kernel capture is claimed today.
[Integration evidence, coverage conditions and limits](validation/2026-11-06-zero-link-integration.md).

Final integration: local main8b3463c, merged API full suite545/1skip rerun on a second dedicated
PostgreSQL DB. Daily service/registry restarted, API ready200 and fresh realtime healthy/lost0;
helper and optional settings unchanged. Daily provenance remains OFF, so no zero-link coverage
is claimed for this host. User's manual edit restored after scoped stash; unrelated docs retained.
Lab services stopped and no remote push. No additional detection pack started.

Next phase selected by user: human-confirmed CLI response. Proposed nonexecuting Decision/Policy
design is on separate branch `design/human-confirmed-response`; builder check found no hidden
planning blockers. No response source/migration/approval/executor exists yet. The6A boundary of
unauthenticated operator IDs must be resolved before exposing approval; local versus remote
approver choice and design approval remain pending, not assumed from a generic confirmation.

## Daily realtime integration and retained-history hotpath — 2026-11-06

Local main now contains reconciliation fix merge a6c73a5 and separately reviewed journal hotpath
fix bc2c234/merge64f8810. The first daily-host acceptance exposed about80s capture lag near the
256MiB logical journal quota: metadata ACKs invalidated byte cache and quota pruning fetched all
expired rows. Three real SQLite regressions failed before the bounded fix, then passed; external
writer and rollback safety remain covered. No quota/retention/schema/evidence semantics changed.

Fresh merged agent418passed/5native skips, Ruff/format/strict mypy pass; preceding API486/1skip
on dedicated PostgreSQL and launcher255/1skip remain unchanged source. Independent journal review
found no actionable issues. Both task branches/worktrees cleaned after merge; other work untouched.

Daily service restarted with existing consent/helper/capabilities, optional components still OFF.
Two passing3-process benign fixtures yielded18/18 native Events in journal and daily PostgreSQL,
checksums valid, all ACKED,0 Detection matches for selected IDs. Startup fixture journal delay
10.9–11.1s; steady fixture1.6–125.6ms, with delivery completing later. No latency SLA claimed.
66s observation:33distinct healthy heartbeats, lost0, repeated actual reconciliation completion.
Initial failed acceptance is retained in report, not counted as pass. Existing evidence not reset;
ordinary retention remains active. User's four dirty documents preserved byte-for-byte.

**Local main and running daily agent updated; no remote push.** No new detection pack, block,
AI/UI, helper privilege or packaging work. [Full integration evidence and limits](validation/2026-11-06-daily-realtime-integration.md).

## Reconciliation fix — backend replay and full verification, 2026-11-06

Commit1512dcf's900 native VM journal Events passed actual loopback HTTP ingestion into a new
PostgreSQL17 lab database. First pass900accepted; second900duplicates; canonical Event readback
and promoted kernel identity exact, journal hash unchanged. Existing UTC `+00:00`→`Z` serialization
was identified as a harness string-comparison issue, not changed in product code. Benign fixture
created0 Detections/Candidates/Incidents. Native capture itself remains November4 evidence.

Fresh API486passed/1private native-report skip (including52 integration passes/1skip), agent411/5
native skips, launcher255/1native skip. All three Ruff/format/strict mypy suites pass; Alembic0008
current=head, migration tests, Compose and foundation pass. Lab services stopped, artifacts retained;
daily host and unrelated main worktree edits untouched. No new rules/features, merge/push or activation.
[Detailed verification](validation/2026-11-04-reconciliation-progress-deadline.md#follow-up-actual-http--postgresql-replay--2026-11-06).

## Realtime reconciliation under backpressure — verified fix branch, 2026-11-04

Fixed a premature reconciliation timeout while lifecycle Events were still being durably written.
Only successful writes through the frozen finite watermark renew an unexpired progress deadline;
the drained HEALTH requirement, gap behavior, journal-before-ACK and helper privileges are unchanged.

Native Ubuntu/ext4 A/B used the same helper and 300 sequential harmless processes with deliberately
slowed journal writes. Old agent failed with235 committed Events; fixed agent committed all900,
all300 process lifecycles, lost0, no coverage gaps, exact journal reopen. Artificial backpressure
completion time22.07s is not a production latency claim. Agent411passed/5native opt-in skips;
Ruff/format/strict mypy pass. Unchanged Rust helper43passed/1native ignore. Independent code review
reported no findings. VM powered off; daily host not activated, no merge/push or new detection rules.
[Verification and limitations](validation/2026-11-04-reconciliation-progress-deadline.md).

The following November3 entry records its original checkpoint, before subsequent native acceptance.
## Detection v1 — first kernel-backed rule, 2026-11-03

Bounded objective/order: [roadmap](detection-v1-roadmap.md). On isolated
`feature/exec-unlinked-detection`, `EXEC_ZERO_LINK_FILE` uses existing strict v2
available regular final-file metadata with link_count0 and complete process
identity. Low/10, exact source Event link; no new collector, privilege, migration,
Candidate/Incident policy, backfill or response. Historical v1 is not rescored.

Six positive/default-engine/HTTP regressions failed before implementation, then
the focused suite passed51/8PostgreSQL skips. Full dedicated PostgreSQL/API suite
passed531/1private native-report skip; Ruff/format and strict mypy64files passed.
Fresh review found one Important raw-type coercion defect: v2 HTTP exec scalars
could normalize before rule validation. Seven real HTTP cases failed before
repair. Scoped v2 pre-normalization guards now reject malformed batches422;
v1/no-provenance behavior stays unchanged. Final focused73passed; complete
API/PostgreSQL545passed/1private native-report skip; agent407passed/5native skips;
launcher255passed/1native skip. Ruff check/format, strict mypy64API/31agent/
14launcher files, Compose/foundation, Alembic0008current/heads and whitespace pass.
No fresh Rust/native build is claimed because production helper is unchanged.
The [VM trial](validation/2026-11-03-zero-link-exec.md) supplies linked/unlinked
owned `/usr/bin/true` controls. New native VM acceptance remains pending; no
guest access, host install, merge or remote publication has been performed.

Integration checkpoint: provenance foundation was merged and pushed to main as
7e1d6b8 after its recorded checks; earlier chronological entries below describe
their checkpoint state, not current branch/remote state.

## Exec File Provenance Foundation — verified feature branch, 2026-11-03

User-approved separate administrator on a new disposable Fedora overlay closed
the real sudo/PAM installer gate. Actual CLI native test passed all4 consent
combinations, unchanged unrelated receipt bytes, exact pre-activation proof-failure
rollback, live worker-lock refusal, actual agent guards and installed-path AGXR3
proof. Administrator privileges/SSH access were revoked, credentials unlinked,
test capabilities removed and VM powered off. Daily host and original VM untouched.

Final API486pass/1private credential-report skip; agent407pass/5native opt-ins;
launcher255pass/1installer-native opt-in, separately passed on VM; Rust43pass/
1native ignore. Lint/format/strict types, migrations/foundation/Compose/whitespace
pass. Fresh review's one material stale-status defect is fixed with6 regressions.
Defined foundation complete on feature branch, **not** whole AegisX completion,
universal malware coverage, standalone packaging or daily-host activation.
No merge/push yet. [Installer acceptance](validation/2026-11-03-provenance-installer-acceptance.md).

## Exec provenance — review defect repaired, 2026-11-03

Fresh whole-branch review found one material defect: a stopped helper's cached
provenance could remain advertised as active through polling fallback/retries.
Session cleanup and source shutdown now invalidate that session-only advisory
status; startup failure before the receive loop is covered too. No wire/metadata
enum, authoritative Event, UUID, ACK, rule or scoring contract changed.

Six regressions were observed RED then GREEN: protocol/disconnect/journal failure,
repeated failed starts, fresh-session recovery, startup-gap failure, normal shutdown
and cancellation; real SQLite evidence remains exact after reopen. Current agent
407passed/5declared native skips, launcher255passed; Ruff/format/strict mypy pass.
Full API486passed/1private credential-report skip and Rust43/1native ignore were
also verified after the fix in the preceding verification run. Native guest
results remain those recorded on November1, not invented fresh kernel reruns.

No remaining Critical/Important code finding from this review; no second review
was substituted for the RED→GREEN fix proof. **Release acceptance still blocked**
on the ordinary-user CLI→sudo/PAM install workflow, not bypassed through root
Python or a sudoers change. Task6 is not marked complete, merged, pushed or activated.
[Full native/review report](validation/2026-10-28-exec-file-provenance.md).

## Exec provenance — Task6 native verification checkpoint, 2026-11-01

Same release helper passed Fedora/Btrfs and Ubuntu/ext4 full source→journal→HTTP
pipeline with credentials independently off/on;60 selected exec Events matched
pre-exec oracles and read-only PostgreSQL/CLI exact metadata audits. Native actual
PID reuse,8 fault/credential combinations, visible ring loss and bounded off/on
overhead samples passed. Both guest PID limits restored, test capabilities removed,
guests powered off; daily helper/service/config/receipts unchanged.

API486passed/1private credential-report skip on a separate clean PostgreSQL suite
DB; agent401passed/5explicit native opt-in skips (provenance cases separately run);
launcher255; Rust43/1native ignore. Lint/format/strict types, migration round trip,
foundation/Compose/whitespace pass. Failed test-harness invocations and corrections
are preserved in the [native report](validation/2026-10-28-exec-file-provenance.md).

**Task6 is not complete and branch is not release-ready:** fresh whole-branch
review is pending; CLI→sudo/PAM installation still needs a suitable independently
authorized environment. Native root-admin fixture staging is not that acceptance.
No sudoers workaround, daily-host activation, new rules/scoring/Incident semantics,
Response, AI or UI was added. No merge/push in this checkpoint.

## Exec provenance — Task5 evidence inspection, 2026-10-31

Bounded read-only CLI Event detail now shows strict existing provenance, exact
u64 values and an explicit identity-scope warning. Legacy absence stays absent;
invalid stored context is omitted, never fabricated. No raw args/environment/
content dump, list/grouping change, history enrichment, rule or score change.
Full API/PostgreSQL486passed/1private credential-native-report skip; launcher216;
Ruff format/check, strict mypy63API/14launcher, foundation, Podman Compose and
whitespace pass. An existing no-raw-payload regression was found and fixed without
weakening its test. Task6 native pipeline/pressure/release review remains pending;
no daily-host activation. [Evidence](validation/2026-10-31-exec-provenance-cli.md).

## Exec provenance — Task4 installer foundation, 2026-10-31

Independent consent CLI, protected root-owned receipt transaction, service guard,
configuration rollback and ordinary-user native proof are implemented. New feature
enable/disable does not renew unrelated consent or alter rules/evidence. All4
credential/provenance combinations and injected commit/restore failures are tested.
Launcher216passed; agent401passed/1native opt-in skip; Rust43passed/1native opt-in
ignored; lint/format/strict mypy and foundation/Compose/whitespace pass.

Same release helper passed AGXR3 proof on Fedora/Btrfs and Ubuntu/ext4; Fedora
also passed actual root-owned receipt consumption with real OS metadata. Test
receipt/caps removed and both guests powered off; no daily-host activation.
Lab user lacks sudo authorization, so CLI→sudo/PAM install is explicitly not
claimed as native acceptance; no authorization workaround was added. Task5 CLI
Event inspection and Task6 pipeline/pressure/review/release gates remain.
[Exact scope and limitations](validation/2026-10-31-provenance-consent-installer.md).

## Exec provenance — Task4 consent consumer, 2026-10-31

Independent root-owned/hash-bound consent validation is implemented as a bounded
Task4 slice. It checks protected per-UID receipt placement, exact helper hash/
capabilities, safe file/parent ownership/modes, no symlinks/set-ID, bounded
nonblocking receipt reads and unambiguous JSON. Credential consent is independent.
35focused tests pass; full agent401passed/1authorized-native-VM skip; Ruff check/
format, strict mypy31source files and whitespace pass. Service forwards the flag
only when real receipt/hash/cap validation succeeds (OS trust metadata attested
in disposable tests; no privileged helper is executed).

Task4 remains incomplete: installer/CLI/native proof/rollback are pending.
Configuration alone still cannot enable provenance. No daily-host install,
receipt/config/service/helper or DB mutation was performed.
Details: [consent consumer](validation/2026-10-31-provenance-consent-consumer.md).

## Exec kernel context — Task3 transport verified, 2026-10-30

AGXR3 helper/agent serialization and strict typed metadata are implemented on the
feature worktree. Global sequence, shared ACK bound, legacy v1/v2 frames, UUIDs,
durable journal and existing collision rejection are preserved. Actual helper
startup mode and metadata counters are separate from credentials; runtime schema3
has a compatible read-only consumer. Real SQLite reopen/retry/capacity tests pass.
Controlled agent-wire-to-HTTP/PostgreSQL/SQLite exact-JSON proof passes. Full
API457passed/1private-report skip; agent366passed/1native opt-in skip; launcher167;
Rust43passed/1native opt-in ignored. Ruff/format, strict mypy, Rustfmt/clippy,
Alembic0008current/heads/drift, foundation, Compose and whitespace pass.

The ordinary service still cannot enable provenance from configuration alone:
independent consent/service wiring belongs to Task4. Tasks4..6 remain pending,
including CLI and complete native/pressure acceptance. Daily-host collection,
rules/scores/Incidents and unrelated main documentation remain untouched.
Details: [transport validation](validation/2026-10-30-exec-context-transport.md).

## Exec kernel context R2 — Task2 gate resolved, 2026-10-30

Metadata2 explicitly labels kernel_inode_superblock and checked filesystem magic;
it is not userspace fstat identity, a unique file key or trust. API v1 evidence
stays unchanged; v2 fields cannot silently enrich it. Legacy320ABI preserved,
enriched384v2 decoded with checked reserved/state/scalar bounds. No extra caps.

Same native test bytes passed ELF/shebang on Fedora/Btrfs6.19 and Ubuntu/ext4
6.8, validating all scalars and original filename. Btrfs kernel0:32 versus
fstat0:34 remains explicitly reported; ext4 both253:1. Independent pre-exec held-FD
mountinfo/fstatfs oracle replaces the invalid universal-fstat assertion.
Full API/PostgreSQL441passed/1private-report skip; focused115; Rust39passed/1host
native opt-in ignore, separately proven in both VMs; Ruff/mypy/fmt/clippy pass.
Fresh review found no Critical/Important/Minor issue. Guests stopped/test caps
removed; daily-host helper/service/DB/receipts and rules unchanged.

Task2 basic feasibility is verified, not whole feature readiness. Tasks3..6
(AGXR3, agent, consent, CLI, full pipeline/overload acceptance) remain pending.
Details: [R2 proof](validation/2026-10-30-exec-context-r2.md).

## Exec File Provenance Task2 — native design gate, 2026-10-29

Continuous execution reached a real design gate, not completion. Prototype adds
a separate checked384byte collector/decoder, retaining legacy320byte ABI via a
Rust wrapper and pre-attach-only fallback. Rust37passed/1native opt-in ignored;
BPF build, fmt and clippy pass. Native test explicitly ran twice as UID1000 in
an isolated Fedora/Btrfs VM with exact CAP_BPF,CAP_PERFMON: both FAILED because
collector `i_sb.s_dev` minor32 differed from retained-FD `fstat` minor34, despite
matching inode. Shebang/other-distro/full-pipeline acceptance was not reached.

This contradicts the approved fstat-device equality oracle. No assertion was
weakened, no field reinterpreted, and Task2 is not marked complete. A design
revision must distinguish superblock context from userspace/subvolume file
identity before Tasks3..6 continue. No new rules, activation or host changes.
VM test caps removed and guest powered off; backing image and daily service intact.
See [failed native gate](validation/2026-10-29-exec-provenance-native-gate.md).

## Exec File Provenance Task1 — API slice, 2026-10-29

On `feature/exec-file-provenance`, the API strictly validates and preserves
optional final-bprm-file metadata inside existing exec Event JSON. Unknown is not
zero/null scalars; legacy absent/null remains omitted; inode unsigned64 survives
SQLite and PostgreSQL. Replays retain original metadata and Detection count;
invalid metadata rejects the entire batch. No rule/score/Incident/service changes.

TDD caught silent field loss and default-serialization null insertion before the
fix. Focused82passed; full API/PostgreSQL408passed/1private-native-report skip;
Ruff check/format, strict mypy62source files, Alembic0008current/heads/check,
foundation/Compose/whitespace passed. Fresh review found no Critical/Important/
Minor issue and independently ran78schema tests. Dedicated PostgreSQL only;
daily-host helper, consent, service and database remain unchanged.

This is API readiness, NOT live exec provenance or improved malware detection.
Tasks2..6 (collector, AGXR3/agent, consent, CLI and native VM acceptance) are pending.
Details: [API acceptance](validation/2026-10-29-exec-provenance-api.md).

## FD context summary — verified, 2026-10-28

Separate feature/fd-context-summary adds read-only context grouping, not a detection
or blocking policy. Query tests21passed on real SQLite/PostgreSQL. An actual SQLite
JSON scalar bool→int conversion was caught; source JSON type is now preserved in
bounded streaming batches and no raw payload is emitted. CLI RED→GREEN covers
empty/filled/text/JSON/caps/errors and actual existing FD rule low/10 evidence.

First read-only live smoke examined10284FD Detections into3groups, no truncation:
5204nonzero-UID proc_self_fd,4968nonzero-UID dev_fd,112UID0 proc_self_fd. Every group
had one distinct process incarnation per match; these are not delivery duplicates.
This does not establish file provenance, authorization or malware. Existing
severity/score/evidence and active daily-host helper/service remain unchanged.
Full branch verification: API/PostgreSQL327passed, agent288passed/one native opt-in
skip, launcher167, Rust29; Ruff format/check, strict mypy, Alembic0008current/heads/
check, Compose and foundation passed. Fresh independent review found no Critical/
Important issue. One minor remains: explicit until year0001 with implicit since
underflows datetime and prints traceback; ordinary present-day windows unaffected.
Scope/rulings/limits: `docs/validation/2026-10-28-fd-context-summary.md`.

Post-merge main verification repeats API327/agent288(+one native opt-in skip)/
launcher167, lint/type/format/Compose/foundation and Alembic0008current/heads.
Installed `aegisx fd-summary` works without reinstall/restart; sample Detection→
Event drilldown validated through the public CLI. New frozen live window examined
10355matches into3groups with no truncation. No underlying false-positive reduction
or malware attribution claim. Main user's four unrelated dirty files are preserved.

## Final main integration verification — 2026-10-28

Credential foundation and the separate schema fix are integrated locally. Main
API/PostgreSQL305passed, including46integration cases and the isolated read-only
native evidence audit. Agent288passed/one native opt-in skip; launcher166passed;
Ruff format/check, strict mypy, Compose/foundation and Alembic0008current/heads/check
pass. Existing unrelated tracked/untracked user documentation edits were preserved.
Daily-host helper hash/rights, active service and database were not changed.

A final Rust run exposed an intermittent test-only circular wait: after final data
send, the test joined its reader before draining tail ACKs. Separate narrow fix
adds only a bounded control-drain in cfg(test), matching the existing production
loop; no runtime/protocol semantics change. Initial stress attempt used duplicate
ACKs incorrectly; independent review caught strict-monotonic rejection. That
attempt was removed, not accommodated by weakening the protocol. Final Rust29,
clippy/fmt and25 repeated duplex cases pass. A temporary send-drain removal still
fails the regression, demonstrating that final draining does not hide a real
send-time deadlock. Mutation was restored before verification/commit.

Main-built helper hash5df806636d69b602cc80bfd8c1b30ec6e7fbb51262d2b6ebb0adf1b411c3ebb5
also passed Ubuntu6.8 native v1/support/extended proofs (10credential records,
zero reported loss/errors), separately from the original worktree-built artifact.
No helper activation on the daily host. Remaining release limits are explicit in
`docs/validation/2026-10-28-operational-portability.md`.

Final post-merge rerun: API305passed, agent288passed/one native opt-in skip,
launcher166passed, Rust29passed; all lint/type/format, release, foundation/Compose
and Alembic0008 checks pass. Read-only daily-host status remains realtime healthy.
Concrete next detection-quality debt: trailing24h EXEC_FD_PATH produced14014low
matches in one status snapshot; sampled FD paths alone cannot establish malicious
execution. Preserve evidence and add trustworthy context before escalating or
considering blocking. No blind allowlist or new response policy was introduced.

## Credential operational/portability follow-up — 2026-10-28

Approved continuous verification advanced beyond the earlier review gate. Separate
schema-alignment fix is published, independently reviewed/corrected and merged into
credential foundation; combined API304passed plus separate native audit1passed,
agent288, launcher166, Rust29; Ruff/mypy/Compose/foundation passed. Alembic0008
repairs the prior name drift without modifying0007 or deleting evidence.

Real Fedora sudo/PAM install, ordinary-user background/API/Podman-PostgreSQL startup,
credential-active runtime, failed-upgrade receipt/env/helper rollback, feature-only
disable, service/helper uninstall and evidence preservation passed. Temporary guest
account rights were restored and VM powered off. Same helper passed native v1,
credential support and normal/extended capture on Ubuntu24.04/kernel6.8 without
changing AppArmor settings; Fedora kernel6.19 retains complete pipeline acceptance.
These are bounded tests, not every-platform or malware efficacy certification.

Details, exact checks and remaining limitations:
`docs/validation/2026-10-28-operational-portability.md`. Main integration verification
follows separately; daily-host helper/privileges/service/database have not changed.
Older handoff sections below describe their historical checkpoints, not current gates.

## Credential foundation handoff — 2026-10-28

Full API suite passes288tests, including real PostgreSQL17 integration and a separate
read-only audit of native VM evidence. Agent288passed/1native opt-in skipped in the
ordinary suite; the native VM case passed separately. Launcher166passed on host/VM;
Rust29passed, fmt/clippy, all three project Ruff/strict mypy checks, Compose config,
foundation and whitespace checks pass. Alembic current/heads match0007; **alembic
check fails known pre-existing double-prefix constraint-name drift**, not counted pass.

Final isolated native pipeline:5credential/12total Events, exact durable reopen,
refused-network buffering, idempotent local/backend replay,2low/10 Detections,
zero Candidate/Incident. Native report and remaining limits:
`docs/validation/2026-10-28-credential-change.md`. First attempts exposed test staging/
database isolation issues; they were fixed/rerun, not hidden with looser assertions.
One fresh whole-branch review found an Important credential-outage duration bug;
the single fix pass added six real-SQLite RED→GREEN regressions spanning retry/start
failures and explicit shutdown. Full host and VM agent suites now each pass288tests;
API288, launcher166 and Rust29 pass again. No further Critical/Important finding
was reported in that review. Feature branch published and remote SHA checked at
4784063fe73ff821df368cc97b76572236cba134 before this documentation follow-up;
the final documentation head is pushed/checked separately. No daily-host helper replacement,
main merge, broad privilege, malware execution or new blocking policy.

All five approved tasks are implemented and their bounded verification is recorded.
The whole repository is NOT declared universally green: old Alembic name drift,
second-distro/kernel acceptance and interactive sudo/PAM installation remain limits.
Raw private logs/reports are retained under
`~/.local/state/aegisx-lab/credential-vm-20261028/credential-foundation-evidence/`.
Worktree stays for review; next authority gate is user review before main/host activation.

## Credential plan Task4 consent and visibility — 2026-10-28

The experimental branch adds `credentials-check/status/enable/disable`, separate
hash-bound consent, launcher-lock exclusion, config rollback and both-receipt/helper
rollback on failed upgrade. Default lifecycle-only installation never renews
credential consent. Disable preserves lifecycle, journal, identity and backend data.
Read-only check/status do not invoke sudo/start/migrate. Preliminary check is NOT
native support proof. Status/watch now distinguish legacy credential-unknown from
v2 active/unavailable/failed and preserve independent lifecycle health.

Native support proof passed in the authorized guest: ordinary Python creates one
owned user-namespace child and verifies an actual credential frame/healthy counters,
post-initialization capability drop and graceful shutdown. No host-root gain; hosts
denying this proof fail closed rather than widening privileges. Launcher166tests
pass on host and VM, including executable filesystem rollback tests; full privileged
interactive installer UX is not claimed by these simulated-capability transaction tests.
Daily host helper/config/service remain unchanged. Final full pipeline, documentation
and fresh review remain Task5; this branch is not yet a completed feature release.

## Credential plan Task3 backend/evidence boundary — 2026-10-28

Strict `process.credentials_changed` ingestion and a pure default rule
`EFFECTIVE_UID_ZERO_TRANSITION` now exist on the experimental feature branch.
Only nonzero→zero EUID with complete task identities/times in the same initial
user namespace matches; low severity/score10, authorization unknown. Drops,
namespace changes/root, already-zero and malformed evidence do not match.
No automatic Candidate, Incident or response policy was added. Existing promoted
process columns are reused; no database migration is needed.

Read-only filtered Event lists and `show event` expose a bounded typed
`credential_change` projection, never arbitrary data/metadata. Local/server
retention policies are version3: exact source/type SECURITY30days, existing ACK,
age and higher-order evidence protection unchanged. Credential gaps cannot claim
polling recovery. Full API suite with a separate migrated PostgreSQL17 container:
274passed; agent282passed/1native opt-in skip; Ruff/strict mypy verified separately.
The dedicated integration test verifies replay, low-only interpretation, exact
Event links, CLI JSON, and authoritative evidence surviving correlation failure.
This is not a release: opt-in installation/status and final native pipeline remain.

## Credential plan Task2 agent boundary — 2026-10-28

The experimental feature branch now has strict AGXR2 credential parsing, task-scoped
deterministic normalization, a separate coverage component, and SQLite commit-before-ACK.
Credential evidence never mutates process membership or lifecycle reconciliation fences.
Failed writes retain one bounded pending Event and retry it before another helper session;
HEALTH cannot acknowledge past that failed write. This pending slot is memory-only:
process death while storage is unavailable cannot be promised lossless. Durable journal
rows survive reopen/replay and preserve quarantine behavior.

Native VM acceptance passed through the real ordinary-user Python source and SQLite
journal: expected main/nonleader UID changes, zero reported loss/errors, exact reopen,
and replay idempotency. Final host and guest agent suites each passed281tests with
the native opt-in case skipped separately; the dedicated native case passed1test.
Ruff format/check, strict mypy and whitespace checks pass.
Capture defaults OFF and requires separate hash-bound feature consent plus exact
root-owned helper capability validation. Receipt consumer was pulled forward from Task4;
no credential enable CLI, backend rule, deployment or host helper update exists yet.

## Credential plan Task1 native gate passed — 2026-10-28

The complete normal/extended/PID-reuse/pending-overflow/reentry/read-fault/
unsupported-hook/ring-loss matrix passes in the authorized Fedora guest, including
separate counts/watermarks, post-attach capability drop and graceful shutdown.
Legacy v1 proof also passes. Rust29tests, fmt/clippy, strict C/shell syntax, release,
foundation and whitespace checks pass. Future ACK regression was mutation-checked:
removing the transmitted-sequence guard fails, restoring it passes.

Task1 is a standalone native helper acceptance, NOT completed agent/API credential
functionality or malware efficacy. Evidence and limitations are recorded in
`docs/validation/2026-10-28-credential-helper-acceptance.md`. The daily host's helper,
service and user changes remain untouched. Proceed to the approved Task2 durable
agent protocol/journal boundary; capture remains off until matching explicit consent.

## VM campaign: high-load transport defect repaired — 2026-10-28

Sequential VM validation continued on the isolated credential feature branch.
Namespace/thread/exec/leader-exit cases, pending collision cleanup, native read-fault,
missing-hook isolation and ring overflow have now passed individual scenarios.
These are capture/failure proofs, not malware classification or whole-feature release.

Actual PID reuse under a temporarily reduced guest-only PID limit exposed a real
duplex deadlock: a blocking helper send could wait on the receiver while that
receiver waited to send its ACK. A small-socket Rust regression reproduced failure;
bounded nonblocking sends now drain/validate controls without advancing ACK state
out of order. Future/unsent ACKs are rejected and stalled sends time out visibly.
The same native PID-reuse workload passes after the fix, with complete separated
incarnations and no reported ring loss. Guest PID limit restored; host unchanged.
Rust28tests, clippy and release build pass. The complete Task1 matrix is being rerun;
Task2 remains gated. No agent/API rollout, rules expansion or host helper update.

## Credential helper native slice — 2026-10-28 (Task 1 still incomplete)

User installed the disclosed build/VM packages; the earlier preflight blocker is
resolved. An ordinary-user QEMU/KVM disposable Fedora44 guest is prepared, with
private overlay/dedicated SSH key and loopback-only inbound SSH. No host directory
or application identity/token is shared. Daily-host helper and service unchanged.

Implemented an isolated optional credential BPF object, checked scalar snapshots,
task identity/pending bound/exit cleanup,128byte decoder, explicit v2 framing and
credential metadata, separate counters, shared bounded ACK and opt-in environment.
Credential-off v1 golden vectors remain unchanged. Backend/agent/consent integration
is NOT implemented and this branch must not be deployed as a finished feature.

Rust27tests pass; fmt/clippy/release build pass. In guest6.19.10-300.fc44.x86_64,
the installed candidate with exactly CAP_BPF,CAP_PERFMON passed the unchanged v1
128process proof and captured five expected native UID transitions, including a
non-leader task. No-op/denied gain generated no false transition. Effective/permitted/
inheritable/ambient capabilities were zero after initialization. A separate native
8192entry pending-map overflow test marked credentials failed without inventing
evidence; lifecycle remained active. This is capture proof, NOT malware detection
or efficacy certification. Details/remaining gates:
`docs/validation/2026-10-28-credential-native-slice.md`.

Task1 is not complete: native reentry/read-fault/namespace/de-thread/ring-saturation,
unsupported-component isolation and fuller mixed-stream acceptance remain. Task2
has NOT started; do not infer the full native feasibility gate from the smoke tests.

## Credential execution preflight — 2026-10-28

User approved the implementation plan; isolated branch
`feature/credential-change-foundation` created fromaaecf7e. Task1 preflight found
Rust/BTF/KVM device, but Clang/bpftool and qemu-kvm/libvirt tooling are not installed
and no disposable VM is identified. No source implementation, build/test claim,
new privilege, helper replacement or VM fixture was made. Task1 remains incomplete;
Task2 is not started. Toolchain/authorized VM setup needs user direction. Details:
`docs/validation/2026-10-28-credential-preflight.md`. Execution-parser heading
format corrected mechanically; approved task scope unchanged.

## Credential-change implementation plan — 2026-10-27

User approved the design in chat. Saved/self-reviewed
`docs/superpowers/plans/2026-10-27-credential-change-foundation.md`: five task-level
deliverables, inline execution with one final independent review, preserving the
current method. Native optional-helper feasibility in an identified disposable VM
is Task1's hard gate before agent/backend work. No authorized VM is assumed from
mere tool availability. Same CAP_BPF,CAP_PERFMON ceiling; no daily-host activation.

Plan fixes AGXR2 framing/payload/counter/ACK boundaries,128byte credential ABI,
8192pending/1MiB credential ring, separate coverage and explicit hash-bound opt-in,
low10 rule and30day evidence policy. These are planned contracts, not implemented
capabilities or measured results. Spec status updated to accepted; implementation
plan awaits user review. Foundation/staged whitespace checks passed; no dependency
installation, product-source edit or application/native test was run for this
docs-only task. Existing main worktree/user changes remain untouched.

## Credential-change foundation design — 2026-10-27

Design-only branch `design/credential-change-foundation`, based on main3e665f5.
Proposed spec: `docs/superpowers/specs/2026-10-27-credential-change-foundation-design.md`.
Current helper/agent/API/retention contracts and primary Linux credential/CO-RE
sources were inspected. Proposed matched commit_creds fentry/fexit evidence is
task-scoped, namespace-aware and separate from process-leader lifecycle membership.
New protocol2, independent credential coverage and explicit opt-in are review
gates; cap ceiling remains CAP_BPF,CAP_PERFMON, not a proven attach result.

One independent read-only builder check reported nothing important left unanswered
for planning. Native hook availability/privilege/portability remain explicit proof
gates, not completed tests. No source, helper install, service restart, new rights,
malware/VM fixture or policy/block action was performed. Foundation and staged
whitespace checks passed for docs-only work; application suites were not rerun.
That initial spec-review status was superseded by the user approval/plan entry above;
no native/runtime capability claim follows from design approval.
## Realtime constraint-name alignment — 2026-10-28

Narrow fix branch adds migration0008_realtime_check_names; historical0007 remains
unchanged. Existing double-prefixed names are renamed in place to model-canonical
names, without replacing constraints, columns, Events or Detection evidence links.
Already-canonical names are accepted; missing/ambiguous states abort transactionally.
Both directions also reject wrong-type, unvalidated or nonstandard-predicate named
constraints instead of silently accepting a schema without the required check.
Lock waiting is bounded5seconds and statement execution30seconds.

Dedicated PostgreSQL17 validation after independent review: full API264passed;
17 migration cases verify
linked evidence/identity preservation, both negative timestamp checks, reversible
downgrade/reupgrade, canonical/ambiguous/missing states, incompatible named
constraints in both directions, and bounded lock failure. A first overlapping
test run shared a destructive test DB and is not acceptance evidence; the final
264-case run used a new dedicated DB sequentially and passed.
Ruff format/check, strict mypy, current/heads/check pass at0008. The earlier
constraint-name drift is repaired on this branch, not ignored by comparison filters.
No live database migration, daily-host helper or service change was performed.
Separate real VM installer acceptance continues outside this narrow fix.

## Installed background/realtime safe acceptance — 2026-10-23

On installed main926511c, all11 harmless host capture groups passed:127 process
Events,129 audited Events including the long listener transitions, complete identities,
checksums/ACK, zero observed gaps in the test window and zero linked Incidents.
The separate normal/temp/FD execution proof passed10 Events/two expected low matches.
Native helper128process load proof passed (CPU0.020s/RSS5352KiB/zero reported ring
loss), including only its own helper's graceful/forced shutdown. Queued-FORK race
diagnostic passed. This is capture/evidence validation, not a malware efficacy claim.

The0.1second listener produced no network Events, confirming the polling blind spot.
Observed timestamp→journal median0.284672s; timestamp→backend median6.932128s,
max28.948767s. Future prevention cannot assume this batched backend path is immediate.
OS-denied setuid and file-renaming fixtures prove process capture only, not attack
classification. No high/critical false positive or linked Incident for these fixtures.

Real installed restart recovered a new healthy realtime agent and successful delivery
in about9.42seconds; identity/credentials unchanged and journal84290→84420, no reset.
Post-restart full local verification passed85065/85065 Events.
No reboot/logout or claim of continuous capture during intentional restart. The
ordinary-user service remains enabled; helper rights/consent unchanged.

API247/PostgreSQL, agent218, launcher156 passed. Initial fresh test-DB run failed
17cases due missing pre-run migration; explicit migration and full rerun resolved
setup without source changes. Ruff/strict mypy, Compose/foundation and migration
current/heads passed; known Alembic naming drift remains. See
`docs/validation/2026-10-23-background-runtime-acceptance.md` for exact boundaries,
artifacts, commands and timing. No application source changed in this verification.

## Background service installed rollout — 2026-10-23

Main fast-forwarded throughf2650ca; editable launcher refreshed from main. The
fixed ordinary-user unit is installed/enabled and Linger=yes was rechecked;
loginctl's normal authorization succeeded without sudo/password injection. Unit
startup alone was not accepted as health: the initial Docker-selected DB caused
401 with the retained agent identity. Service was stopped, a read-only digest
comparison proved that identity belongs to the existing Podman DB, and local
ignored `.env` now explicitly pins `AEGISX_COMPOSE_COMMAND="podman compose"`.
The checkout setting survives boot without exporting secrets into the unit.

Installed status subsequently reported Enhanced realtime healthy, reported lost0,
last delivery succeeded,1recent device and the same23enrolled devices. The local
journal verified72254/72254 Events. API acknowledged real delivery batches. Existing
helper consent/capabilities remained CAP_BPF,CAP_PERFMON; no root Python was used.
This proves real background collection at that time, not universal detection or
reboot acceptance. The service is left enabled for normal monitoring.

The earlier failed attempts exhausted the configured3starts/300seconds budget;
an explicit restart correctly hit start-limit-hit. After fixing provider selection,
the exact owned unit's failed state was reset and startup resumed. Manual recovery
is documented rather than silently removing the restart limit. Live-service testing
also exposed two legacy CLI tests sharing the real launcher lock; their module now
uses private temporary state. Launcher156passed with the real service installed.
The main user's four dirty paths and old recovery stash remain intact.

## Background service foundation — 2026-10-23

`feature/background-service` adds a fixed ordinary-user systemd service, prepared
worker, explicit installer consent/default boot setup and CLI lifecycle. Default
`run` requests background startup; `--foreground` retains diagnostics. Unit state
and collector heartbeat remain distinct. No root Python, new realtime capability,
evidence deletion, engine semantics, Policy/Decision or response execution changes.

Full API247passed with PostgreSQL enabled, agent218passed, launcher156passed after
the final review fixes. All three Ruff format/check and strict project-configured
mypy passed (59/29/12source files). Compose Docker/Podman config, foundation checks,
unit syntax/ownership tests and branch whitespace checks passed. Alembic upgrade,
current and heads agree on0007; `alembic check` still fails on the known pre-existing
double-prefixed check-constraint names. That debt is not fixed by this branch.

Real isolated transient systemd acceptance verified capture/delivery, restart and
graceful stop (exit0/no API listener/owned DB stopped). It caught a real missing
agent entrypoint invocation that mocked argv tests had missed; fixed argv now calls
the actual agent main function. One fresh whole-branch review found two Important
issues: interrupted database startup cleanup and installer tool-directory lookup.
Both gained failing regressions before repair; actual detached-DB interruption
acceptance now returns130 and leaves its owned container stopped. Existing/unknown
database ownership is preserved. The minor realtime consent instruction was fixed
to stop→change helper consent→start because the live worker holds the safety lock.

No observed reboot/logout proof is claimed. Permanent main integration/host
installation status is recorded separately after rollout. See
`docs/validation/2026-10-23-background-service.md` for commands and isolation.

## CLI-first installed rollout — 2026-10-23

User approved integration; main fast-forwarded to4006181, then the ordinary-user
launcher was refreshed with editable `uv tool install --force` from this main
checkout. API environment was synchronized without Textual. No native helper
build, sudo, privileged installation or realtime-consent change was performed.
The four pre-existing user dirty paths remain; the manual's overlapping one-line
edit was stashed/restored exactly. Other three files retained identical SHA256.
The recovery stash is intentionally retained, not silently dropped.

Before merge and again on merged main: API247passed with all PostgreSQL tests
enabled, agent218passed, launcher104passed. All three Ruff format/check and strict
mypy checks passed (59/29/10source files). Docker/Podman Compose and foundation
validation passed. Committed CLI changes are whitespace-clean; full dirty-worktree
`git diff --check` still reports the user's existing two Markdown hard-break
trailing spaces in the realtime design spec; those were not modified.

Real installed-command acceptance used a separate Compose project
`aegisx-cli-smoke-20261023`, loopback DB port55440, its own database/volume and
private temporary agent state. Process mode was explicitly polling for this
smoke only; actual `.env`, production DB and normal journal were unchanged.
`aegisx run` started PostgreSQL, API and agent without a console. From the home
directory, installed `status/devices/events/detections/candidates/incidents/show`
and bounded `watch --count 2` returned valid JSON. Status showed one recent device,
real polling/delivery health and a low LISTENER_OPENED match, not malware proof.

Ctrl+C returned130, released launcher state, stopped owned API/agent and newly
started PostgreSQL, and left no API listener/agent/console process. With that
database stopped, installed `status --json` returned sanitized QUERY_UNAVAILABLE
without starting services. Temporary journal verification passed181/181:
172ACKED,9PENDING,0quarantined,0coverage gaps. Pending-at-stop data remains durable;
this is not a claim every captured Event was delivered before shutdown.

Remaining: known Alembic constraint-name drift, beyond200 detail-link pagination,
and unfinished Persistence acceptance on its independent branch. This rollout
does not complete Persistence or prove Enhanced realtime/security efficacy.

## CLI-first operator migration — 2026-10-23

User-approved replacement of the terminal UI on `feature/cli-first` fromc1aed3d.
Default `run` now supervises API/agent only with foreground logs and Ctrl+C cleanup;
`--no-ui` is a deprecated no-op. No Textual dependency or console executable remains.
Read-only query/runtime code and tests moved to `operator`, not deleted with the UI.

- Public reads: `status`, `devices`, `events`, `detections`, `candidates`, `incidents`,
  `show <kind> <uuid>`, `watch`. SQL filters/paging default50/max200; timezone-aware
  inclusive ranges, exact severity/rule/type/status, stable timestamp/UUID ordering.
- Details preserve source Event UUIDs, Candidate/Incident associations and Incident
  audit transitions. References/timeline are capped200 and disclose `has_more`;
  paging those detail associations beyond200 is a known limitation.
- JSON schema version1; watch streams sampled NDJSON summaries, not every Event.
  It uses inherited output streams without buffering its full lifetime. Text
  escapes controls; projections exclude tokens/digests and raw Event data/metadata.
- Reads never invoke Compose, migrations, sudo or the run lock. Database failure
  is nonzero/sanitized, not empty success. Missing/stale runtime stays unknown;
  zero detections is not a coverage guarantee. Local journal/realtime/maintenance
  command semantics are unchanged.
- Final full API247passed on an isolated PostgreSQL17 tmpfs container; agent218passed;
  launcher104passed. Real execution ingestion/replay→Detection→CLI→source Event
  is tested, plus real decoder-process JSON, unsafe terminal names, paging/filter
  boundaries, watch sampling/SIGINT, missing DB and missing prepared environment.
- Ruff format/check and strict mypy passed (API59/agent29/launcher10 source files).
  Alembic upgrade/current/heads reach0007; Docker/Podman Compose config and foundation
  checks pass. `alembic check` FAILS on an existing0007 constraint-name mismatch:
  `ck_events_ck_events_non_negative_*` versus model `ck_events_non_negative_*`.
  Reproduced using unchanged main source with the same dependency environment.
  No migration/model/engine/ingestion/agent changes are included here.
- Fresh whole-branch review found two Important defects. Four RED regressions
  showed lifecycle flags before reads could start the stack; these now refuse
  before project/runtime/lock access. Two real PostgreSQL RED regressions showed
  missing database/role errors escaped the sanitized boundary, including terminal
  control bytes in the role; driver errors now return nonzero sanitized JSON.
  Both fixes and the complete suites passed. No deferred Minor review findings.

Main's unrelated edits and the unfinished Persistence branches are untouched;
installed `aegisx` is not silently switched. No live malware, privilege test,
response execution, AI or new UI. Runtime acceptance here is isolated CLI/DB and
automated lifecycle tests, not a new real-host eBPF/security benchmark.

[Verification and branch-use commands](validation/2026-10-23-cli-first.md).

## Submission-first Persistence implementation preparation

The user approved the read-only privileged Persistence design on 2026-10-09
and prioritized a submission-ready Linux monitoring/detection slice over later
commercial features. The [implementation plan](superpowers/plans/2026-10-09-persistence-evidence-foundation.md)
covers scanner/protocol, authenticated sandbox installation, atomic journal
baseline, typed Events/two low-context rules, existing CLI integration and safe
end-to-end acceptance. Product implementation has not started; written-plan
review and execution-method selection remain pending. No privilege was installed,
no Incident policy changed and no blocking/AI/new UI was added by this preparation.

## Verified baseline checkpoint

Fresh pre-commit verification on 2026-10-09: API/PostgreSQL 246 passed,
agent 218 passed, isolated launcher 95 passed; all Python Ruff format/check and
strict mypy checks passed. Alembic remains at the single 0007 head. Compose and
foundation checks passed. The native helper was unchanged and was not retested
in this checkpoint. Unrelated user edits remain outside the commit.

[Repeatable verification commands](validation/2026-10-09-baseline.md) preserve
live evidence and require a dedicated PostgreSQL test database. Persistence is
the next design gate, not an implemented collector or an Incident policy.

## Realtime journal throughput hardening

Status: complete and verified on 2026-10-09;
final-code real-host acceptance is recorded in the report below.

- Confirmed that each lifecycle append scans the complete retained journal to calculate
  payload quota. The real 65,567-row journal showed a full-table SUM scan with median
  16.805 ms over 100 reads. A scratch production-store probe measured append median
  0.115 ms at 100 retained rows versus 5.136 ms at 20,000 ACKED rows.
- Added an exact connection-local usage cache checked inside the SQLite write transaction
  and invalidated by external commits, own mutations, rollback, maintenance and restart.
  Commit publication uses the pre-commit data version to avoid blessing stale usage.
- Review found an existing quota-prune/retry collision amplified by caching. Incoming
  batch/gap-report IDs are now protected from automatic pruning, preserving ACKED state
  and exact quota admission. A failing regression was reproduced and repaired.
- Same scratch workload at 20,000 retained rows: median append 5.136 -> 0.123 ms
  (about 42x in this run); 100 rows remained 0.115 ms. No schema/protocol, checksum,
  FULL durability, Event/Detection/Correlation/Incident, ACK-order or timeout change.
- Agent: 218 passed including 11 new cache/quota tests; API/PostgreSQL: 246;
  isolated launcher: 95. Ruff format/check and strict mypy passed (29/58/9 files).
  Alembic current/heads remain 0007; Compose config and feature whitespace checks passed.
- First safe host run passed 11/11 fixture groups and all 127 Events/checksums/ACK/data
  equivalence, zero thread Events and no new gaps alongside full API tests. After a
  final-source restart, the second run again passed all 127 Events/11 groups with no
  new gaps while the final 246/246 API/PostgreSQL suite ran concurrently.
- [Diagnosis and repair record](validation/2026-10-09-realtime-throughput-diagnosis.md)
  includes measurements, safety boundaries and limitations. This fixes a demonstrated
  bottleneck, not proof of all timeout causes or unlimited endpoint capacity.

## First bounded Execution Behavior Pack

Status: complete, verified and independently reviewed on 2026-10-09; final acceptance report
is in [the validation record](validation/2026-10-09-execution-behavior.md).

- Default registry now includes `EXEC_TEMP_PATH` (low/10), `EXEC_TEMP_PATH_UID0`
  (medium/20) and `EXEC_FD_PATH` (low/10) alongside `LISTENER_OPENED`.
  Complete realtime identity/source and unambiguous absolute invocation paths are
  required; UID branches are exclusive. These are contextual signals, never malware,
  fileless or privilege-escalation proof. Current UID is real UID, not effective UID.
- Event UUID retry, Event/Detection transaction and evidence links remain unchanged.
  Reasons safely bound path excerpts; full paths stay in Events. No database migration,
  collector privilege change, Incident 6A change, correlation strategy or blocking.
- Added malformed/boundary/benign unit tests, real PostgreSQL ingestion/replay tests
  and real-repository Textual drill-down. API: 246 passed; agent: 207; launcher: 95.
  Ruff format/check, strict mypy (58/29/9 source files), Alembic head 0007, Compose
  validation and feature-path whitespace checks passed. Unrelated user edits are retained.
- Harmless host fixtures exercise normal, temporary-path and FD-path `/usr/bin/true`;
  UID-0 is synthetic only. Early runs captured all 10 fixture lifecycle Events with
  two low/10 Detections, no normal-program Detection, and no linked Candidate/Incident.
  The final harness checks complete identity, expected source paths and runtime samples.
  Final-code host proof also passed all three fixtures/10 Events/two low matches with
  zero new gaps and healthy lost=0 samples; final concurrent API suite passed 246/246.
- Under concurrent full-suite/tooling load, a later reconciliation timeout/fallback
  occurred and was recorded as a coverage gap. This capacity limitation is not fixed
  by these rules; no loss-free endurance or universal malware coverage is claimed.
- [Execution guide](execution-behavior.md) and the CLI manual include exact meanings,
  limitations and the safe test command. Response, AI and later attack packs remain absent.

## Realtime reconciliation race repair

Status: complete and verified on 2026-10-07, including two fresh safe-host runs and a concurrent
full API/PostgreSQL suite load run.

- Periodic snapshots no longer block lifecycle journaling/ACK. A post-snapshot HEALTH ordering
  fence freezes a finite produced watermark and waits for that prefix to be consumed; newer Events
  can continue arriving. One snapshot task, four-heartbeat deadline, and session cleanup remain
  bounded. Real missing starts still open a coverage gap; no warning/evidence check was suppressed.
- EXIT-during-scan preserves evidence long enough for comparison. Review exposed a stale-PID
  false-negative in simple retention; kernel incarnation-to-`/proc` start-tick matching now rejects
  distinct-incarnation reuse, missing metadata, and ambiguous matches. Canonical Event identities
  and Detection/Correlation/Incident semantics are unchanged; no migration or privilege change.
- The first attempted empty-queue fence was rejected after a real-host run timed out under full
  test load. The failed artifact is retained. The final-code first run passed 11/11 harmless fixture
  groups, all 127 lifecycle Events/checksums/ACK/backend equivalence, zero thread Events, zero gaps,
  one low Detection/Candidate, and no high-risk benign result. A second run alongside all 193
  API/PostgreSQL tests also passed all 127 Events and recorded zero gaps. Network remains polling.
- Agent: 207 passed; API with dedicated PostgreSQL: 193 passed; isolated launcher: 95 passed.
  Ruff/strict mypy, Alembic head `0007`, Compose config, and whitespace checks passed. Native proof
  passed 128 processes, zero reported ring loss, capability drop, and owned-helper cleanup.
- [Repair and evidence report](validation/2026-10-07-reconciliation-repair.md) records the precise
  fence, rejected attempt, fresh host artifact, verification, and polling identity limitations.

## Safe real-host security-scenario validation

Status: validation completed on 2026-10-06; operational coverage gate failed.

- Exercised 11 bounded benign fixture groups on the user's already-running stack: short processes,
  burst of 32, exec chain, harmless encoded interpreter, temporary executable, denied unprivileged
  `setuid(0)` attempt, owned-file renames, threads, controlled child SIGTERM, and long/short loopback
  listeners. No malware/exploit, root grant, external target, or real-document mutation was used.
- All fixture lifecycle checks passed (127 Events). Read-only audit verified all 127 local checksums,
  ACK states, API data equivalence, kernel identity/order, and signal 15. API `+00:00`/`Z` timestamp
  normalization caused an initial comparator false failure; the separate audited artifact corrects
  this without rewriting the original report.
- Long listener: opened/closed, one low/score-5 Detection, one low-confidence score-5 Candidate,
  zero linked Incidents. The 0.1-second listener had no network Events, confirming the polling blind
  spot. No malware/privilege/file-behavior rules exist, so these are capture facts, not threat-detection
  passes.
- Observed one reconciliation gap (about 10.46 seconds) with fallback/recovery. A safe deterministic
  reproducer proves the coordinator can compare a snapshot before consuming an already-queued
  FORK and declare a false mismatch. Current host-gap logging lacks the PID/watermark needed to
  conclusively attribute the individual host gap. The defect remained unfixed at that run; no evidence check was
  weakened to obtain a green result.
- Native helper proof: 128-process load, zero reported ring loss, 0.030 seconds CPU, 5256 KiB RSS,
  capability drop and cleanup passed. Fresh API/PostgreSQL suite: 193 passed; agent suite: 193 passed.
  Script Ruff format/check and Git whitespace passed. Production application code was not modified.
- Full findings, evidence IDs, exact delay measurements, commands, and remaining limitations are in
  [the validation report](validation/2026-10-06-safe-host-validation.md).

## Console automatic Overview refresh and local runtime visibility

Status: complete and verified on 2026-10-06.

- Root cause: the console loaded only on mount/manual `r` and displayed a hard-coded polling-only
  warning. Real host diagnosis confirmed `REALTIME_HEALTHY`, zero reported loss, and successful
  `202 Accepted` ingestion; old UI snapshots did not prove collection failure.
- Overview/headline counts now refresh every 5 seconds. Reads never overlap, have a 15-second
  timeout, retain the previous view on failure, and preserve surviving selection/scroll position.
  Detailed evidence tables remain held until explicit `r`/`c`, preventing high-volume incoming
  Events from moving an investigation. Automatic reads retain drill-down filters; `p` pauses or
  resumes database updates while collection and runtime-health checks continue.
- The agent publishes private atomic `agent-runtime.json` status every 2 seconds off the asyncio
  thread, marking graceful shutdown stopped. It contains only PID, timestamp, coordinator state,
  current-session lost counter, and last completed delivery outcome. Status-write failures do not
  interrupt evidence processing. No new Event type, database table, or migration is needed.
- The console verifies a bounded schema, process liveness, and a 15-second freshness limit. Missing,
  invalid, dead-process, or stale status cannot claim healthy realtime. The reader rejects symlinks,
  oversized files, and non-regular files without blocking on a FIFO. This local advisory status is
  not authoritative evidence or an all-endpoint coverage guarantee.
- Real-host console proof used the development repository read-only: Enhanced realtime healthy,
  lost=0, one recent device, timer-driven refresh without pressing `r`, and unchanged selected
  Event during a later automatic tick. Runtime stopped reporting healthy after launcher shutdown.
  Normal monitoring during this proof added legitimate host Events; existing evidence was not
  reset or deleted.
- Full API suite: `193 passed` with dedicated PostgreSQL integration enabled. Agent: `193 passed`.
  Launcher: `95 passed`. API/agent Ruff format/check and strict mypy passed on 57/29 source files.
  `git diff --check` passed. Helper source/capabilities, Event semantics, Detection/Correlation,
  Incident policy, and response behavior were not modified.
- Observed remaining limitation: terminal Ctrl+C can produce the pre-existing
  `realtime_process_shutdown_failed` / `ConnectionResetError` warning because the helper receives
  the terminal signal before the agent finishes graceful socket shutdown. Launcher/API/agent/helper
  exited; no child remained. This patch does not change process-group shutdown behavior.

## Realtime Process Telemetry Foundation

Status: complete and verified on 2026-10-06.

### Delivered behavior

- Added an explicit-consent Enhanced mode for Linux process-leader fork/exec/exit telemetry. The
  Rust/libbpf CO-RE helper is the only privileged component; the Python agent and API remain
  unprivileged. Standard polling remains the default and continues to work without eBPF tooling or
  capabilities.
- Defined canonical realtime identity as `(boot_id, tgid, process_start_boottime_ns)`. Kernel
  boottime is projected through a bounded clock anchor, and lifecycle Event UUIDv5 values are
  deterministic across retry/restart. `process.exec_observed` describes evidence the collector can
  prove; it is not mislabeled as a new process start.
- Added a versioned, canonical, sequenced Unix `SOCK_SEQPACKET` protocol with a 16 KiB payload
  bound, session-scoped cumulative ACKs, strict startup environment, bounded queueing, heartbeat
  health counters, and fail-closed protocol validation.
- The agent writes lifecycle evidence to its private schema-v3 SQLite journal before ACKing the
  helper. Server duplicates are accepted idempotently; local evidence becomes `ACKED` only after
  the API accepts it or confirms it was already present.
- Helper loss, protocol errors, kernel ring loss, storage failure, clock regression, and fallback
  boundaries become bounded `telemetry.coverage_gap` evidence. Reconciliation suppresses invented
  starts/exits while handing off between realtime and baseline-only polling.
- Added promoted PostgreSQL realtime identity fields and Alembic
  `0007_realtime_process_identity`. Retention protects meaningful realtime evidence linked through
  Detection/Correlation/Incident relationships. Coverage gaps do not create a Detection.
- Added `aegisx realtime-check`, `realtime-status`, `realtime-enable`, and `realtime-disable`.
  Enable/disable require explicit consent. Installation uses the fixed
  `/usr/libexec/aegisx/aegisx-ebpf-helper` path, verifies hash/owner/mode/probe, grants exactly
  `CAP_BPF,CAP_PERFMON`, and rolls back failed replacement. Disable removes only the helper,
  receipt, and non-evidence process baseline; Event/journal/PostgreSQL evidence is preserved.

### Verification evidence

- API: `178 passed` with `AEGISX_TEST_POSTGRES_URL` pointed at the dedicated
  `aegisx_realtime_test` PostgreSQL database. This covered promoted identity, idempotent ingestion,
  meaningful correlation, retention protection, coverage-gap non-detection, and transaction
  isolation. Ruff format/check passed; strict mypy passed on 56 source files.
- Agent: `191 passed`, including the fake-helper end-to-end chain from protocol decoding through
  durable local `PENDING`, cumulative ACK, helper-disconnect coverage gap, restart deduplication,
  duplicate backend acceptance, local `ACKED`, and checksum verification. Ruff format/check passed;
  strict mypy passed on 28 source files.
- Launcher: `95 passed` with isolated state. Ruff format/check passed; strict mypy passed on 9
  source files.
- Native helper: Cargo format passed; Clippy passed with warnings denied; Cargo audit scanned 93
  dependencies with no vulnerability report; all 16 Rust tests passed; release build succeeded.
  ELF inspection confirmed three `tp_btf/sched_process_*` programs, bounded maps, `license`, `.BTF`,
  and `.BTF.ext`. Rust/Python protocol golden-vector coverage passed.
- Supported-host proof passed on Fedora kernel `7.1.9-200.fc44.x86_64`, clang 22.1.8, bpftool
  7.6.0, and Rust 1.99.0. The installed root-owned mode-0755 helper had only
  `cap_bpf,cap_perfmon`; both agent and helper had zero effective capabilities after attach. It
  captured the target fork/exec/exit identity and a bounded load of 128 processes with zero ring
  loss, 0.010 seconds helper CPU, about 5.2 MiB RSS, and clean graceful/forced shutdown behavior.
  The proof helper and consent receipt were removed afterward and mode returned to Standard
  polling without deleting evidence.
- Alembic `heads/current`, `upgrade head`, `0007 -> 0006 -> 0007`, Docker Compose config, Podman
  Compose config, `scripts/check-foundation.sh`, and `git diff --check` passed. The single head is
  `0007_realtime_process_identity`.

### Security and scope boundary

- This observes process lifecycle; it does not block, kill, quarantine, isolate, or otherwise
  respond. Incident semantics and promotion policy were not changed. Decision/Response, network
  eBPF, attack packs, AI, web UI, notifications, raw live-tail, and centralized secret-bearing logs
  were not added.
- Realtime process telemetry currently supports little-endian Linux with readable BTF and exact
  capability support. Only `x86_64` was built and proven here; `aarch64` remains unverified and is
  not claimed as a release artifact.
- This is still a source/development install, not a signed portable package or managed systemd
  service. Network/system collection remains polling, kernel/helper failure creates an explicit
  coverage gap, and no monitoring system can claim complete visibility when the kernel or local
  storage cannot deliver evidence.

## Operator signal hygiene

Status: complete and verified.

- Replaced the misleading `ACTIVE / RECENT DEVICES` card with
  `ENROLLED / RECENT / STALE`. Enrollment is configuration state; recent means telemetry within the
  configured 90-second default threshold.
- The Overview security table and 24-hour headline now include only deterministic Detection matches
  with `score_contribution > 0`. Score-zero matches remain unchanged in PostgreSQL and remain
  inspectable in `Detections [4]`; their 24-hour count is shown separately as informational.
- `Needs attention` now requires an active Incident to have at least one linked Candidate,
  Detection, and Event. Active rows missing any of those relationships are counted in a visible data
  quality warning and are not silently treated as actionable security cases.
- Added a pytest session guard that refuses `AEGISX_TEST_POSTGRES_URL` when it targets the exact
  development database `aegisx`. The guard's allow/refuse boundaries are unit-tested.
- No Event, Detection, Candidate, device record, telemetry semantic, risk score, Incident workflow,
  or response behavior was changed. No database migration is required.

Focused verification: 34 console/guard tests passed. A fresh dedicated PostgreSQL database was
migrated through `0006_event_retention_index`; its console integration file passed 2 tests,
including positive-score/informational separation and incomplete-Incident exclusion. Pointing the
test URL at `aegisx` was rejected before collection with exit code 4.

Before cleanup, a new PostgreSQL custom-format backup was validated with `pg_restore --list` and
stored mode `0600` at
`/home/nguyenloc/.local/state/aegisx/backups/aegisx-pre-signal-hygiene-20260924.dump`. A guarded
transaction then deleted only the three previously audited development/test Incident IDs. The two
evidence-less `P/1` rows and the `TEST_ELIGIBLE/1` row had to retain their audited identities and
link counts or the transaction would abort. Post-delete read-only verification found zero of those
Incident IDs and confirmed that the two linked Candidates, two Detections, and two Events from the
test Incident still exist. No Device, Event, Detection, or Candidate was deleted; the development
database now has zero Incident rows.

Final verification on 2026-09-24: the complete API suite ran with all PostgreSQL integration tests
enabled and passed `159` tests; agent passed `84`; launcher passed `67` with isolated state. Ruff
format/check and strict mypy passed for API, agent, and launcher. Docker Compose and Podman Compose
configuration validation, `scripts/check-foundation.sh`, and `git diff --check` passed. The isolated
database was restored to the single `0006_event_retention_index (head)`, showed zero sessions, and
was dropped; the development database was not reset or dropped.

## Operator triage Overview and evidence drill-down

Status: complete, verified, and merged; polling limitations remain explicit.

- Added immutable Overview read models and bounded, redacted SQL projections. Active attention
  means `OPEN`/`INVESTIGATING` workflow, ordered by severity/risk/evidence time/UUID, not malware
  attribution. The inclusive trailing 24-hour Detection summary uses SQL grouping/count/min/max.
- Added exact Incident UUID association drill-down and device UUID/rule ID Detection history,
  independently capped at 200 rows per evidence list. Read-only aggregation preserves evidence.
- Final-review hardening now keeps severity and score in the Detection-group identity, follows a
  selected Detection to its exact safe-field source Event, labels retained scope separately for
  each evidence table, and runs detail reads in cancellable generation-guarded workers. A newer
  selection or refresh supersedes an older read without blocking tab navigation or Quit.
- Overview section titles render displayed rows against total matching rows. The repository still
  performs bounded SQL reads and does not expose Event payloads, metadata, tokens, or command lines.
- Made Overview the default console tab with keys `1`–`6`, Enter drill-down, `c` clear, stable
  UUID-based selection and stale-generation rejection, truthful empty/error states,
  confidence/disposition, and polling warnings. Refresh reloads unfiltered tables.
- Added real PostgreSQL boundary, ordering, isolation, association, redaction, and no-mutation
  checks, plus UI refresh/filter/failure coverage. No migration, promotion policy, or response
  behavior changed. Alembic remains at `0006_event_retention_index`.
- Updated the [operator manual](aegisx-cli-manual.md) and
  [implementation map](implementation-map.md) with the current workflow and limitations.

### Read-only audit of the three existing development Incidents

On 2026-09-22, a PostgreSQL `BEGIN READ ONLY` transaction audited all three rows without deleting,
updating, or attaching evidence:

| Incident | Policy/version | Candidate / Detection / Event links | Provenance finding |
|---|---|---:|---|
| `75a1be00-4460-4a75-ac20-7d533b230aff` | `P` / 1 | 0 / 0 / 0 | Title `T`; synthetic development row with no evidence relationship |
| `ad30a7ae-2d90-4c0e-8857-c1bc9143ae3b` | `P` / 1 | 0 / 0 / 0 | Title `T`; synthetic development row with no evidence relationship |
| `2452dff1-202a-4bba-95d9-fe60fbe4a85c` | `TEST_ELIGIBLE` / 1 | 2 / 2 / 2 | `TEST_STRATEGY`, `TEST_RULE`, and source/type `test`; test provenance |

The third Incident links Candidates `2a7c3f94-61fc-4ee4-a7ee-3ff3e9236402` and
`5d1bcd70-dcba-445c-8ba5-4c64020b5b43`, Detections
`bcfadc79-dd8b-45f6-97e0-929bba290f47` and `ddba9797-00b0-4c39-8cc4-64bf7eb2c9fe`, and Events
`9393febb-c820-4256-bee9-c66990178ec7` and `bf0af23e-7090-461d-92bb-ed1cd836ed01`. It has one
system-created `OPEN` transition. These are test/development artifacts, not proof of attacks on the
host. The two evidence-less `P` rows expose old synthetic data quality debt; this read-only audit did
not repair or remove them.

### Final-review hardening verification

The continuation inspected the interrupted fixer's entire uncommitted diff before accepting it.
Focused console/repository coverage produced `28 passed`; the combined focused console plus
PostgreSQL-console file produced `29 passed, 1 skipped` only while the PostgreSQL URL was absent.
After creating and migrating the dedicated `aegisx_console_test` database, its console integration
file produced `2 passed`, and the complete API suite with PostgreSQL produced `153 passed`.

Full API Ruff format checked 83 files, Ruff check passed, strict mypy reported no issues in 56
source files, `scripts/check-foundation.sh` passed, and `git diff --check` passed. Alembic was restored
to the single `0006_event_retention_index (head)`. The exact dedicated test database had zero active
sessions, was dropped, and enumeration confirmed only the unchanged development database `aegisx`;
the PostgreSQL service and rootless Podman socket started for verification were stopped without
deleting the persistent volume.

### Verification commands and results

Verified at code commit `4655410` on 2026-09-18 and refreshed on 2026-09-22 (Asia/Ho_Chi_Minh).
The final run produced:

| Command | Result |
|---|---|
| `uv run --project apps/api pytest apps/api/tests/console -q` | 19 passed, 9.23s |
| `AEGISX_TEST_POSTGRES_URL=... uv run --project apps/api pytest apps/api/tests/integration -q` | 22 passed, 5.92s; no skips |
| `AEGISX_TEST_POSTGRES_URL=... uv run --project apps/api pytest apps/api/tests -q` | 143 passed, 16.26s; no skips |
| `uv run --project apps/agent pytest apps/agent/tests -q` | 84 passed, 0.54s |
| `AEGISX_AGENT_STATE_DIR=<fresh-test-directory> uv run --project tools/launcher pytest tools/launcher/tests -q` | 67 passed, 0.16s |
| `uv run --project apps/api ruff format --check apps/api/src apps/api/tests` | 83 files already formatted |
| `uv run --project apps/agent ruff format --check apps/agent/src apps/agent/tests` | 31 files already formatted |
| `uv run --project tools/launcher ruff format --check tools/launcher/src tools/launcher/tests` | 11 files already formatted |
| `uv run --project apps/api ruff check apps/api/src apps/api/tests` | All checks passed |
| `uv run --project apps/agent ruff check apps/agent/src apps/agent/tests` | All checks passed |
| `uv run --project tools/launcher ruff check tools/launcher/src tools/launcher/tests` | All checks passed |
| `(cd apps/api && uv run mypy)` | No issues in 56 source files |
| `(cd apps/agent && uv run mypy)` | No issues in 19 source files |
| `(cd tools/launcher && uv run mypy)` | No issues in 7 source files |
| `sh scripts/check-foundation.sh` | Passed |
| `docker compose --env-file .env.example config --quiet` | Exit 0 |
| `podman compose --env-file .env.example config --quiet` | Exit 0 |

The fresh database `aegisx_console_test` was created on 2026-09-18, migrated from empty through all
six revisions, and used for the first complete run (143 API and 22 integration tests). It remained
after the interrupted session and was reused for the final verification above. The password-free
connection shape was `postgresql+asyncpg://...@127.0.0.1:5432/aegisx_console_test`. No development
database was reset or dropped.

The Incident migration round-trip test intentionally ends at `0005_incident_foundation`, so after
the full suite the following commands were run again with `DATABASE_URL` set to that test URL:

```bash
uv run --project apps/api alembic -c apps/api/alembic.ini upgrade head
uv run --project apps/api alembic -c apps/api/alembic.ini current
uv run --project apps/api alembic -c apps/api/alembic.ini heads
```

Both `current` and the single `heads` result were `0006_event_retention_index (head)`.
After test processes exited, `pg_stat_activity` showed zero sessions for `aegisx_console_test`;
the termination query was restricted to that exact database and affected zero sessions.
`DROP DATABASE aegisx_console_test` succeeded. Enumeration of the two named databases then returned
only `aegisx`. Runtime verification used the existing rootless Podman PostgreSQL service; both
Compose providers passed configuration validation, which alone does not prove Docker runtime access.

### Controlled host acceptance

On 2026-09-18 the owner's existing launcher held the singleton lock, so it was left untouched;
`aegisx run` correctly refused. Direct feature console smoke succeeded. A temporary acceptance
harness initially read the UI before its database worker completed; it stopped its listener in
`finally`, was corrected to await the worker, and was rerun after the interrupted session. No
production fix was required and incomplete runs are not counted as acceptance.

On 2026-09-22, current process inspection found no owner launcher or test listener. The existing
PostgreSQL container was stopped and the rootless socket inactive. `aegisx doctor` passed and
`aegisx local-verify` checked 10,956 valid Events. Started the user Podman socket without enabling
persistence, then ran `AEGISX_COMPOSE_COMMAND='podman compose' aegisx run` in this feature worktree.
API readiness passed and the real foreground console rendered Overview. The controlled run used
the normal agent state path and UID 1000.

```bash
ss -ltn '( sport = :49152 )'
python3 -m http.server 49152 --bind 127.0.0.1
python3 -c 'import time; time.sleep(0.1)'
aegisx local-verify
```

The listener served an empty temporary directory. Before starting it, waited 35 seconds and
observed advancing complete network baselines without that endpoint. Listener PID `13266` ran
from `2026-09-21T17:01:09.833879Z` to `17:02:21.373182Z` (over two 30-second collection intervals),
then received SIGINT (Ctrl-C equivalent) and exited 0. Waited another 70 seconds; two later complete
baseline snapshots excluded the endpoint. All following timestamps are UTC, equivalent to
2026-09-22 local time.

| Evidence | Before at 17:00:34 | After at 17:03:31 |
|---|---:|---:|
| Event | 33,467 | 33,686 |
| Detection | 2,222 | 2,223 |
| Candidate | 6 | 6 |
| Incident | 3 | 3 |

Only the targeted listener's rows are attributed to the experiment; aggregate Event counts also
include normal background collection. Device UUID: `f20eb0f5-0e5a-4455-9925-f98069ae7aba`.

- Open Event `96406d7b-2a62-49d4-ab61-8f01b3b562c9`, observed at
  `17:01:36.625995Z`, yielded Detection `abf3b869-70f3-4fb7-b87e-bcbc12e70881`,
  rule `LISTENER_OPENED`, severity `low`, score 5.
- Close Event `55375312-9316-4bc1-8262-c7a34ab87a9e`, observed at
  `17:02:37.224740Z`, created no Detection under the current rules. Exactly one opened and one
  closed Event remained for this endpoint/run; repeated snapshots did not duplicate the Detection.
- Overview showed the device's low/5 listener group with 3 matches (including 2 unrelated earlier
  matches). Live PostgreSQL-backed Textual Enter navigation reached the exact new Detection UUID;
  its source-Event FK was checked against the open Event above. `c` and `r` reloaded successfully.
  Overview counts were 23 active Devices, 1 recent Device, 3 active Incidents, 2 groups and 43
  Detection matches. The actual foreground console also refreshed with `r` and exited with `q`.
- SQL counts plus ordered-ID digests for all four pre-test evidence sets matched afterward,
  proving no pre-existing evidence IDs were deleted. No prune/reset command was run.
- The 0.1-second benign process PID `14321` had zero matching Events after the complete scans.
  This was missed activity, explicitly a polling limitation, not a successful detection.
- The endpoint was absent from final network baselines; `ss` showed no listener on 49152, and an
  unprivileged bind to `127.0.0.1:49152` succeeded after cleanup.
- Final `aegisx local-verify`: `valid=true checked_events=11343 first_bad_sequence=none
  failure_category=none`. `q` restored terminal modes; no launcher/API/agent/console/test-server
  process or port-8000 listener remained, and `launcher.json` was removed. Launcher-owned
  PostgreSQL stopped normally without volume deletion. The user socket was returned to inactive;
  the empty HTTP directory and isolated launcher-test directory were removed.

Polling still misses short-lived processes and suppresses transitions when complete snapshots
cannot be established. The current informational/low rules and low-confidence process/listener
Candidate do not establish malware and have no production Incident-promotion policy. Group detail
is device/rule history, not a 24-hour severity/score-only filter; refresh clears filters. No
external targets, exploit payloads, credential attempts, privilege changes, persistence, firewall changes,
response actions, or blocking were involved. `git diff --check` and the milestone whitespace check
passed. Branch review/integration is handled separately; this task does not push or merge.

## Milestone 0 — Repository Foundation

Status: complete with Docker access limitation documented below.

### Completed work

- Initialized Git on branch `main`.
- Added repository formatting, ignore, environment, pre-commit, and toolchain policies.
- Added API, agent, web, and shared-contract boundaries without later-milestone code.
- Added PostgreSQL 17 Compose configuration with localhost-only binding, health check, 256 MiB limit, persistent volume, and SELinux-compatible read-only initialization mount.
- Added foundation validation, Make targets, README, and initial technical documentation.

### Tests executed

- `git check-ignore -q .env && test -z "$(git check-ignore .env.example)" && git diff --check` — passed.
- `docker compose --env-file .env.example config --quiet` — passed.
- `docker version --format '{{.Server.Version}}'` — client worked; daemon access denied because the current user is not in group `docker`.
- `podman compose --env-file .env.example up -d --wait postgres` — initially failed because SELinux denied the bind mount; passed after adding the `Z` relabel option.
- `podman compose --env-file .env.example exec -T postgres pg_isready -U aegisx -d aegisx` — passed, accepting connections.
- `podman compose --env-file .env.example exec -T postgres psql -U aegisx -d aegisx -v ON_ERROR_STOP=1 -c 'SELECT 1;'` — passed, returned one row.
- `podman compose --env-file .env.example down` — passed; `aegisx_postgres_data` remained present.
- `make CONTAINER_COMPOSE='podman compose' check` — passed; foundation script, whitespace validation, and Compose parsing all returned exit code 0.

### Known limitations

- Docker runtime commands fail for user `nguyenloc` because `/var/run/docker.sock` is owned by `root:docker` and the user is not a member of `docker`. Rootless Podman was used for successful runtime verification.
- Git identity is now configured locally and verified commits are pushed to `origin/main`.
- Application code and production authentication/TLS do not exist in Milestone 0.

### Technical decisions

- Use a modular monolith and exclude Redis until measured realtime scaling requires it.
- Bind development PostgreSQL to loopback only and preserve data across normal shutdown.
- Support both Docker Compose and rootless Podman Compose through an overridable Make variable.
- Keep planned behavior explicitly labeled in documentation.

### Next milestone

Milestone 1 — Backend Foundation: FastAPI configuration and logging, health/readiness, async SQLAlchemy, Alembic, Device and Event models, validated telemetry ingestion, and tests.

## Milestone 1 — Backend Foundation

Status: complete.

### Completed work

- Added the Python 3.12 `uv` project, validated settings, structured logging, FastAPI factory, and liveness endpoint.
- Added async SQLAlchemy infrastructure plus Device and Event models with evidence and correlation fields.
- Added the explicit `0001_device_event` Alembic migration; application code does not use `create_all()`.
- Added database readiness and Linux device registration with one-time opaque tokens; only token digests are persisted.
- Added bearer device authentication and typed batch ingestion for initial process/system events with UUID idempotency.

### Tests executed

- `pytest` model and migration tests — 3 passed.
- Ruff — passed.
- mypy — passed on 13 source files.
- PostgreSQL Alembic `upgrade head`, `downgrade base`, and second `upgrade head` — passed.
- PostgreSQL inspection — confirmed `alembic_version`, `devices`, and `events` tables.
- Full suite after registration work — 9 passed; Ruff and mypy passed on 18 source files.
- Runtime curl smoke — liveness returned `ok`, readiness returned `ready`, registration returned 201, and PostgreSQL contained the registered device.
- Full suite after ingestion work — 12 passed; Ruff and mypy passed on 20 source files.
- Runtime ingestion smoke — first submission returned `accepted=1`, identical retry returned `duplicates=1`, and PostgreSQL contained one event with promoted PID and executable fields.

### Remaining work

Milestone 1 has no remaining definition-of-done work. API container packaging and production transport/authentication hardening remain later cross-cutting work.

### Next milestone

Milestone 2 — Linux Agent Foundation: device identity, API client, ProcessCollector, SystemCollector, normalization, bounded delivery, logging, and tests.

## Detection Requirements Addendum

Status: incorporated into documentation and deferred to dependency-appropriate milestones.

- Added behavior-first detection families, modular pack boundaries, correlation keys, optional ATT&CK metadata, safe validation metrics, and mandatory benign comparison tests.
- No existing architecture or completed API work required rework.
- Detection packs remain intentionally deferred until process/network/file/authentication/Wi-Fi telemetry dependencies exist and Milestones 4-5 are active.
- Milestone 2 remains active; detection backlog work must not interrupt the Linux agent foundation.

## Milestone 2 — Linux Agent Foundation

Status: complete.

### Completed work

- Stable device UUID and API credentials persisted with file mode `0600`.
- Real Linux SystemCollector and bounded ProcessCollector behind collector interfaces.
- API registration/client, event normalization, batching, and `collect-once` CLI.
- Private bounded SQLite outbox with queue-first delivery and offline recovery.
- HTTP error classification, single-event quarantine isolation, structured cycle logs, and bounded periodic backoff.
- Root Make targets for agent sync, tests, lint, typing, and one-shot execution.

### Tests executed

- Agent suite — 9 passed; Ruff and mypy passed on 12 source files.
- Real one-shot run — accepted 81 events in 478 ms without root.
- Pre-alignment PostgreSQL verification — 40 legacy snapshot events then named `process.started`, 40 `process.resource_usage`, and one `system.status` event for the demo device.
- Agent suite after outbox work — 13 passed; Ruff and mypy passed on 13 source files.
- Real offline recovery — API down queued 81 events; API recovery flushed 162 old/new events and left zero queued. PostgreSQL contained 80 lifecycle, 80 resource, and two system events.
- Final agent suite — 22 passed; Ruff formatting/lint and mypy passed on 15 source files.

### Remaining work

Milestone 2 has no remaining definition-of-done work. Packaging a systemd unit remains later hardening work.

### Next milestone

Milestone 3 — Network Telemetry: active connections, listening sockets, process association where available, normalized persistence, and a local-listener demonstration.

## Milestone 3 — Network Telemetry

Status: complete.

### Completed work

- Added bounded psutil NetworkCollector for TCP/UDP listeners and active connections.
- Added typed API schemas plus promoted/indexed local/remote address, port, protocol, state, and PID fields.
- Added and applied Alembic migration `0002_network_fields`.
- Included network telemetry in one-shot and continuous agent collection.

### Tests executed

- Agent suite — 25 passed; Ruff and mypy passed on 16 source files.
- API suite — 13 passed; Ruff and mypy passed on 20 source files.
- PostgreSQL migration reached `0002_network_fields` and exposed all six promoted network columns.
- Pre-alignment local listener demo — Python HTTP server on `127.0.0.1:8765` was observed under the former `network.listener` name with the correct PID and LISTEN state.

### Known limitations

- PID association depends on OS visibility and may be unavailable without additional privileges.
- This milestone collects socket state snapshots; packet capture and DNS telemetry are intentionally excluded.

### Next milestone

Alignment Patch — required before Milestone 4.

## Alignment Patch

Status: complete. Milestone 4 has not begun.

### Completed work

- Persisted a private process baseline keyed by `(PID, create_time)`; the initial scan creates only a baseline and later scans emit `process.started` solely for newly observed identities.
- Renamed socket snapshot evidence to `network.listener_observed` and `network.connection_observed`; no opened/closed transition is claimed.
- Made `telemetry_batch_limit` the authoritative runtime ingestion bound instead of retaining a contradictory schema constant.
- Added FastAPI shutdown disposal for async database engine resources.
- Added an automated PostgreSQL integration test covering real Device registration, authenticated Event ingestion, typed/promoted persistence, and cleanup.
- Retained SQLite tests for fast isolation while adding dialect-level PostgreSQL coverage.

### Verification

- PostgreSQL Alembic upgrade reached head through the asyncpg/PostgreSQL path.
- PostgreSQL Device/Event integration test passed against the healthy Compose service.
- Full test, Ruff, mypy, migration, and integration results are recorded in the completion report for this patch.

### Next milestone

Milestone 4 — Detection Engine. It remains intentionally unstarted until this patch is reviewed.

## Milestone 4 — Detection Engine Foundation

Status: foundation and first rule set implemented; later detection packs are intentionally excluded.

### Completed work

- Added a typed `DetectionRule` protocol, independently testable process/listener rules, duplicate-safe indexed `RuleRegistry`, rule-agnostic `DetectionEngine`, immutable rule/result values, and deterministic clamped scoring.
- Implemented `PROCESS_STARTED` as informational with contribution 0 and `LISTENER_OBSERVED` as low severity with contribution 5.
- Deferred `HIGH_RESOURCE_USAGE` because a single current sample cannot prove sustained abuse.
- Added `Detection` persistence and Alembic `0003_detection_foundation` with Device/source-Event foreign keys, evidence UUIDs, bounded score, reason, severity, and query indexes.
- Extracted telemetry mapping, deduplication, detection evaluation, and atomic persistence into `TelemetryIngestionService`; the FastAPI route no longer owns detection logic.
- Added rule match/non-match/malformed/evidence tests, registry/engine/scoring tests, a benign Python development-listener test, model/migration tests, duplicate-ingestion coverage, and PostgreSQL Event/Detection integration coverage.

### Scope boundary

No correlation, incidents, AI, notifications, UI, ransomware, brute-force, port-scan, persistence, DNS, or Wi-Fi detection was added.

### Verification

- API suite with PostgreSQL integration enabled — 29 passed.
- Agent suite — 25 passed.
- API and agent Ruff format/lint — passed.
- API mypy — passed on 33 source files; agent mypy — passed on 16 source files.
- PostgreSQL Alembic upgrade/current/heads — `0003_detection_foundation (head)`.

## Milestone 5A — Correlation Engine Foundation

Status: implemented as one deterministic, evidence-first Candidate strategy; incident workflow remains unimplemented.

### Completed work

- Added a typed, registry-indexed correlation engine and the `PROCESS_LISTENER_ACTIVITY` strategy over persisted `PROCESS_STARTED` and `LISTENER_OBSERVED` Detections.
- Uses the canonical process identity `(device_id, pid, started_at)`, an inclusive configured window, and an exact-one-eligible-identity rule to reject ambiguous relationships and old PID reuse outside the window.
- Added `CorrelationCandidate` persistence under Alembic `0004_correlation_foundation`, including relational Detection/Event evidence and a globally unique deterministic SHA-256 key.
- Added idempotency: one immutable Candidate per process identity; duplicate retries/repeated listener snapshots do not append evidence or inflate the score.
- Integrated correlation after Event/Detection flush in a nested savepoint. A correlation-only failure rolls back Candidate work, logs the failure, and still commits valid authoritative Event/Detection evidence.
- Kept the behavior neutral: the current pair is low confidence with score 5; it associates a listener snapshot with a recent process identity and does not label it malicious, newly opened, or an Incident.

### Known limitations

- Candidate creation intentionally loses later listener/repeated-snapshot timeline detail until correlation lifecycle semantics are designed.
- There is no Candidate API, background reconciliation after a correlation-only failure, device-risk aggregate, incident conversion, AI, notification, or UI behavior.
- The correlation failure log currently lists every accepted Event ID in its triggering batch, including accepted Events without a Detection.
- The service currently persists a generic hardcoded reason for the first strategy; future strategies need a result-level reason contract. The model relationship test also needs a fresh-session round-trip assertion rather than relying on the current SQLAlchemy identity map.

### Verification

- API suite with PostgreSQL integration enabled — 51 passed, including the real PostgreSQL Candidate flow.
- Agent suite — 25 passed.
- API and agent Ruff format and lint — passed.
- API mypy — passed on 43 source files; agent mypy — passed on 16 source files.
- PostgreSQL Alembic `upgrade head`, `current`, and `heads` — `0004_correlation_foundation (head)`.

## Milestone 5B — Telemetry Fidelity & Operational Hardening

Status: complete and verified.

### Task 1 — Development environment

- Repaired the malformed PostgreSQL `volumes` entry in `compose.yaml` without changing the service's ports, credentials, health check, resource limit, security options, or named-volume lifecycle.
- `docker compose --env-file .env.example config --quiet` passed and the rendered configuration contains both the named PostgreSQL data volume and read-only SELinux-labelled initialization bind mount.
- Docker runtime access remains unavailable to user `nguyenloc`: `/var/run/docker.sock` is owned by `root:docker` and the user is not a member of `docker`.
- Rootless `podman compose --env-file .env.example up -d --wait postgres` reported the service healthy; `pg_isready` accepted connections and `SELECT 1 AS compose_postgres_ok` returned one row.

### Task 2 — Truthful process exits

- Added `process.exited` to schema version 1. It carries the prior incarnation's positive PID and required `started_at`; the Event timestamp records when absence was observed rather than claiming an exact kernel exit time.
- Lifecycle state now stores versioned `(PID, create_time)` records and writes them with private mode `0600`, file/directory synchronization, and atomic replacement. Existing version-1 baselines remain readable.
- Starts and exits require complete consecutive snapshots. Enumeration failure, lookup races/access denial, or missing `create_time` suppress lifecycle transitions and preserve the prior baseline; resource observations from readable records may still be emitted.
- The collector continues scanning identities after the detailed-output cap, preventing `max_processes` from manufacturing exits. PID reuse emits an exit for the old incarnation and a start for the new one.
- Focused verification: process collector `9 passed`; telemetry API `10 passed`; agent/API Ruff checks passed; strict agent mypy passed on 16 source files and API mypy passed on 43 source files.

### Task 3 — Network state transitions

- Retained snapshot-safe listener/connection observed events and added endpoint-presence `network.listener_opened`, `network.listener_closed`, `network.connection_opened`, and `network.connection_closed` events.
- Canonical listener identity is `(protocol, local_ip, local_port)`; connection identity adds `(remote_ip, remote_port)`. IPs are canonicalized. PID and socket state remain attributes because their OS visibility can vary.
- The first complete snapshot establishes a private atomic baseline. Only complete consecutive snapshots generate transitions; repeated snapshots are idempotent, while collection errors or malformed addresses retain the prior baseline.
- Duplicate canonical identities remain observable but cannot generate an opened event with an arbitrary PID; state records the endpoint without process attribution. Observed and transition outputs are separately bounded, and the full identity snapshot is still persisted.
- Open/closed means endpoint presence changed between collector snapshots, not a precise kernel timestamp or proof of a TCP handshake. Missing process `create_time` prevents process-incarnation attribution but not endpoint identity.
- Focused verification: network collector `11 passed`; all four network transition API cases passed; agent/API Ruff checks and strict mypy passed.

### Task 4 — Async outbox boundary

- Added `AsyncOutbox`, which opens SQLite and runs every queue operation through `asyncio.to_thread`; the runner now awaits enqueue, peek, acknowledge, quarantine, counts, and close.
- One async lock serializes the shared SQLite connection. Cancellation waits for an in-flight worker call before releasing the lock, preventing a cancelled coroutine from allowing overlapping connection access.
- The synchronous `Outbox` remains the single owner of schema, sequence ordering, UUID idempotency, bounded eviction, quarantine transactions, and persistence across restarts; no new service or infrastructure was introduced.
- Focused outbox/runner verification passed `10` tests, including real ordering/idempotency/quarantine behavior, worker-thread execution, serialization, and cancellation safety. Ruff and strict mypy passed.

### Task 5 — Correlation operational observability

- Correlation evaluation/persistence semantics remain unchanged. The service now exposes only the selected strategy IDs needed for observability.
- After the authoritative outer commit, ingestion emits one bounded `correlation_outcome` record with strategy IDs, safe device ID, outcome, evidence commit status, and candidate count or exception-class failure category.
- Failure logs set `evidence_committed=true` only after Event/Detection commit succeeds. An outer-commit failure emits no false survival claim.
- Removed accepted Event UUID lists and avoided tokens, command lines, raw telemetry, metadata, exception messages, and payload-bearing stack output.
- Focused verification passed four outcome/failure-boundary cases; API Ruff and strict mypy passed.

### Final verification

- API suite with real PostgreSQL integration enabled: `59 passed`.
- Agent suite: `43 passed`.
- API Ruff format/check: 59 files formatted and lint-clean; strict mypy passed on 43 source files.
- Agent Ruff format/check: 24 files formatted and lint-clean; strict mypy passed on 16 source files.
- Alembic on an isolated PostgreSQL database: upgrade `base -> 0004_correlation_foundation`, current/heads at `0004`, downgrade `0004 -> base`, and second upgrade/current to `0004` all passed. Milestone 5B adds no relational schema and requires no new migration.
- Development PostgreSQL remained healthy and accepted `SELECT 1`; the isolated migration database was dropped after verification.
- `docker compose --env-file .env.example config --quiet`, foundation checks, `git diff --check`, and final scope/status checks passed. Docker daemon runtime remains unavailable to the current non-`docker` user, so runtime health was verified through rootless Podman.
- Incident, AI, UI, notifications, advanced attack detection packs, DNS, Wi-Fi, and packaging/onboarding UX were not started.
- Final self-review added a regression guard that separately caps `process.exited` output without truncating the identity snapshot; excess exits are intentionally omitted rather than replayed later with stale evidence.

### Scope boundary

Incident, AI, UI, notifications, advanced attack detection packs, DNS, Wi-Fi, and packaging/onboarding UX remain unstarted.

## Milestone 6A — Incident Foundation

Status: implemented and unit-verified; PostgreSQL integration tests require `AEGISX_TEST_POSTGRES_URL`.

### Completed work

- Added `Incident` and `IncidentStatusTransition` SQLAlchemy models with full check constraints (status, disposition, severity, risk, version, evidence bounds, closed_at invariant, resolved-disposition invariant).
- Added association tables `incident_correlation_candidates`, `incident_detections`, `incident_events` with cascade deletes; candidate is uniquely attachable to exactly one Incident.
- Added Alembic migration `0005_incident_foundation` (after `0004_correlation_foundation`); no active-group unique index added as per approved spec.
- Added `apps/api/src/aegisx_api/incident/policies.py` — `IncidentDecision` dataclass, abstract `IncidentPromotionPolicy`, and `IncidentPolicyRegistry` with duplicate-guard registration and thread-safe clear.
- Added `apps/api/src/aegisx_api/services/incident.py` — `IncidentService.process_candidate()` implementing the full approved pipeline: confidence/score gate → policy lookup → `evaluate()` → idempotency check → advisory-lock acquisition with 2-second bounded timeout → sliding-window grouping query → attach-to-existing or create-new with audit transition → structured observability.
- Advisory lock key is derived from `grouping_key` SHA-256 → first 8 bytes → signed 64-bit big-endian integer. Collisions only serialize unrelated promotions; all DB filtering uses the full 64-char `grouping_key` string.
- `TelemetryIngestionService` extended: accepts `IncidentService`, calls `process_candidate()` per candidate in its own savepoint. A failure in the Incident savepoint never rolls back the already-committed `CorrelationCandidate`.
- `Device` model updated with `incidents` relationship.
- Added 26 unit tests in `tests/incident/test_incident_service.py` covering: policy registry, no-policy gate, low-confidence gate, low-score gate, never-promote gate, severity computation, hash-to-lock-id determinism and range, collision identity safety.
- Added 2 PostgreSQL integration tests in `tests/integration/test_postgres_incident.py` (skipped without DB): incident creation + in-window attachment + out-of-window new episode; savepoint failure preserves Candidate.

### PROCESS_LISTENER_ACTIVITY status

- No production promotion policy added for `PROCESS_LISTENER_ACTIVITY`.
- The candidate remains low confidence, aggregate score 5, and will NOT automatically create an Incident.

### Scope boundary at 6A acceptance

AI Investigator, UI, notifications, response actions, background reconciliation, packaging, and Milestone 6B+ work had not started when 6A was accepted. The developer bundle documented below was added afterward; AI was subsequently removed from the roadmap.

### Verification

- API suite: 84 passed, 3 skipped (PostgreSQL integration skipped without `AEGISX_TEST_POSTGRES_URL`).
- Agent suite: unchanged, 43 passed.
- API Ruff format/check: clean on 46 source files.
- API mypy strict: clean on 46 source files.
- Alembic: migration `0005_incident_foundation` is the single head.

## One-Command Developer Bundle

Status: implemented and smoke-tested.

### Completed work

- Preserved the rejected external AI/Decision/detection experiment on local branch `rescue/ai-work-20260910`; `main` remains based on the accepted 6A implementation.
- Added the dependency-free `aegisx` launcher package plus one-time `scripts/install-aegisx` editable installation.
- Added repository/environment discovery, safe Compose argv handling, Docker-to-Podman fallback, automatic user `podman.socket` startup, PostgreSQL readiness, dependency sync, Alembic migration, API readiness gating, host-agent startup, child supervision, and ownership-aware cleanup.
- Added private atomic single-instance state with live PID rejection and instance-ID cleanup protection.
- Removed AI Investigator from the active roadmap and current-product documentation. No AI provider dependency or implementation exists on `main`.
- Corrected the launcher's readiness target from the initially tested wrong `/api/v1/health/ready` path to the actual `/health/ready` endpoint using a red/green regression test.
- Removed the stale, empty `action_decisions` table left by the external experiment and restored the development database marker from `0006_decision_foundation` to accepted head `0005_incident_foundation`. A recoverable PostgreSQL custom-format backup is stored at `/home/nguyenloc/.local/state/aegisx/backups/aegisx-pre-0006-cleanup-20260910.dump`.

### Runtime smoke evidence

- Installed executable resolved as `/home/nguyenloc/.local/bin/aegisx`.
- `aegisx --help` and `aegisx doctor` succeeded from `/tmp`.
- Final real launch rejected inaccessible Docker, selected rootless Podman, reached PostgreSQL healthy, migrated to `0005_incident_foundation`, returned HTTP 200 from `/health/ready`, and delivered an agent cycle with 264 accepted events, zero queued, and zero quarantined.
- `Ctrl+C` stopped Uvicorn and the agent, removed launcher ownership state, and preserved the PostgreSQL service that was already running.

### Final verification

- API suite against an isolated real PostgreSQL database: `102 passed`.
- Agent suite: `43 passed`; launcher suite: `39 passed`.
- API, agent, and launcher Ruff format/check passed; strict mypy passed on 46, 16, and 7 source files respectively.
- Alembic `current` and `heads` both reported `0005_incident_foundation (head)` after the suite's PostgreSQL downgrade/upgrade round trip.
- Docker Compose and Podman Compose configuration validation, repository foundation checks, and `git diff --check` passed.
- Fixed a 6A verification defect: the advisory-lock timeout integration test now uses a valid shared device and requires the PostgreSQL `statement_timeout` database error instead of accepting any unrelated exception.
- The isolated verification database was dropped after testing. Final launcher shutdown left no API/agent child process or launcher state file.

### Scope boundary

This bundle does not change telemetry, Detection, CorrelationCandidate, Incident, or scoring semantics. Decision/Policy, response execution, UI, notifications, new detection packs, and production eBPF CO-RE deployment remain separate work.

## Terminal Operator Console

Status: implemented and smoke-tested.

### Completed work

- Recovered only the visual intent of the discarded Textual prototype; removed its Gemini/AI wording, nonexistent `Incident.decisions` dependency, fake incidents, and unsafe unbounded ORM access.
- Added a read-only console repository that returns bounded immutable display records and counts for Devices, Events, Detections, CorrelationCandidates, and Incidents. Device token digests and raw Event payloads are not exposed.
- Added the operator Overview read model: active `OPEN`/`INVESTIGATING` Incidents are ordered by persisted severity, risk, evidence time, and UUID; Detection matches are grouped server-side by device, rule, severity, and score over the inclusive `[now - 24h, now]` window. The read does not select raw Event payloads, token digests, or command-line fields and does not alter stored evidence.
- Added ID-based read-only drill-down for an exact `(device_id, rule_id)` Detection group and an exact Incident UUID. Incident Candidate, Detection, and Event associations are queried separately with server-side ordering and limits rather than eager-loading complete relationship collections.
- Drill-down limits normalize independently to `1..200`; the general dashboard retains its separate maximum of 500. Event evidence exposes only promoted display fields and does not select raw `data` or `metadata` payloads.
- Added a six-tab Textual console that opens on Overview. Keys `1` through `6` select Overview
  and the five stored-evidence domains, `Enter` follows immutable Incident or Detection-group keys,
  `c` reloads the unfiltered snapshot, `r` refreshes manually, and `q` exits.
- Overview prioritizes active Incidents and grouped trailing-24-hour Detection activity ahead of
  lifetime evidence volume. The empty state is the non-verdict copy `No active incidents detected;
  monitoring remains active.`; stored Event, Detection, Candidate, and Incident totals remain
  explicitly labeled as stored evidence in status.
- A failed refresh retains every table from the last successful snapshot and reports `Data stale`
  with that snapshot's timestamp. A first-load failure reports `Data unavailable` without rendering
  zero counts, and bounded UI errors never expose the underlying exception text.
- `aegisx run` now starts API/agent quietly and runs the console in the foreground. `aegisx run --no-ui` preserves raw log mode. Console exit or interruption triggers the existing ownership-aware process cleanup.
- Fixed launcher child-process session handling after a detached TUI left mouse-report escape sequences reaching Bash as bogus commands. Launcher children now remain in the launcher's foreground terminal process group, with a real process-group regression test.

### Runtime smoke evidence

- From `/tmp`, `aegisx run` selected rootless Podman after inaccessible Docker, opened `AegisX — Operator Console`, and loaded current PostgreSQL counts and Device rows.
- Sending `q` returned exit code 0, removed launcher state, and left no API, agent, or console child process.
- After the session fix, an end-to-end `aegisx run` accepted `r`, refreshed to current PostgreSQL counts, then accepted `q`, returned exit code 0, restored Textual terminal modes, and left no API, agent, or console child process.

### Verification

- API suite against isolated PostgreSQL: `105 passed`; agent suite: `43 passed`; launcher suite: `41 passed`.
- API, agent, and launcher Ruff format/check passed; strict mypy passed on 51, 16, and 7 source files respectively.
- Console-focused repository and Textual pilot coverage passed 3 tests, including refresh and secret-safe failure output.
- Operator Overview repository coverage passed `5 tests`, including inclusive time boundaries, deterministic Incident UUID tie-breaking, immutable secret-safe rows, and aggregation of 1,000 stored Detections into one display group without deleting history. Console Ruff and API strict mypy checks passed.
- Console repository coverage passed `7 tests` after ID-based drill-down, including exact immutable-key filtering, deterministic timestamp/UUID ordering, missing-Incident handling, independent 200-row evidence caps, and SQL-level Event payload redaction. Console Ruff format/check and API strict mypy passed.
- Dedicated triage-query verification used the password-free URL class
  `postgresql+asyncpg://<user>:<password>@127.0.0.1:5432/aegisx_console_test`, migrated
  through `0006_event_retention_index (head)`, and passed the new PostgreSQL integration test
  `1 passed`. Without `AEGISX_TEST_POSTGRES_URL`, the same test produced the required explicit
  `1 skipped`; the isolated database was dropped after verification while the development database
  remained present.
- Launcher regression verification passed 42 tests; launcher Ruff and strict mypy remained clean.
- Overview/navigation Textual coverage passed `9 tests`, including exact immutable-key drill-down,
  clear-filter reload, disappeared-evidence retention, non-verdict empty copy, stale snapshot
  retention, and secret-safe initial failure. Console Ruff format/check and API strict mypy passed.
- Compose validation, foundation validation, Alembic current/heads, and whitespace checks passed. The isolated console verification database was removed afterward.

### Scope boundary

This is a local terminal interface, not a web or desktop UI. Cross-machine signed/checksummed release packaging remains the next packaging stage. AI, Decision/Policy, response actions, notifications, and new Incident promotion behavior were not added.

## Telemetry Signal Quality Hardening

Status: implemented and verified on the feature branch.

### Quiet, truthful collection defaults

- `process.resource_usage`, `network.listener_observed`, and
  `network.connection_observed` agent output is disabled by default. Explicit environment settings
  can opt back into these high-volume observations without weakening private baseline comparison.
- The first complete process/network collection establishes baselines without fabricating lifecycle
  transitions. Later `started`/`exited` and `opened`/`closed` Events still require trustworthy
  consecutive snapshots and remain enabled by default.
- A two-cycle real-agent audit using isolated agent state produced only two `system.status`, two
  truthful `process.exited`, and one `network.connection_opened` Event. It produced zero resource or
  network observation Events and zero Detections. The exact audit Device and temporary state were
  removed afterward; existing development evidence was not reset.

### Detection and correlation

- Replaced the default `LISTENER_OBSERVED` rule with `LISTENER_OPENED` over
  `network.listener_opened`. It remains low severity with deterministic contribution 5 and neutral
  wording. Historical and opt-in listener observation Events persist without a default Detection.
- `PROCESS_LISTENER_ACTIVITY` now requires `PROCESS_STARTED` plus `LISTENER_OPENED`. Its inclusive
  time window, process identity, one-Candidate key, low confidence, score calculation, savepoint,
  and persistence semantics are unchanged. Repeated unchanged snapshots cannot create a Candidate.

### Console and development operations

- The Device table separates enrollment from telemetry status. Telemetry is `recent` at the exact
  configured boundary, then `stale`; never-seen and disabled devices are explicit. The default
  threshold is 90 seconds and is bounded from 5 to 86,400 seconds.
- The terminal console permanently warns that polling may miss activity and that AegisX does not
  prevent attacks. Rule matches are explicitly not automatic alerts.
- Added `aegisx dev-reset --yes`. It refuses missing confirmation, non-development or malformed
  environment selection, missing Compose, provider failure, and a concurrent launcher. Successful
  execution removes only Compose PostgreSQL volumes; agent identity/outbox state is preserved. The
  destructive command was not invoked during verification.

### Verification

- API: `109 passed` with all 17 PostgreSQL integration tests enabled on an isolated database.
- Agent: `47 passed`; launcher: `52 passed` with isolated launcher state.
- API, agent, and launcher Ruff format/check passed. Strict mypy passed on 51, 16, and 7 source
  files respectively.
- Alembic isolated PostgreSQL `upgrade head`, `current`, and `heads` reached
  `0005_incident_foundation (head)`. The isolated database was dropped afterward.
- Docker Compose and Podman Compose configuration validation and `git diff --check` passed. A real
  feature-branch `aegisx run` selected Podman, rendered the coverage warning and priority recency
  columns, refreshed on `r`, exited on `q`, restored terminal modes, removed launcher ownership
  state, and left no API/agent/console child. PostgreSQL remained healthy.

### Remaining limitations and scope

- Polling can miss short-lived activity between snapshots. Missing permissions, malformed socket
  data, or process races deliberately suppress transitions instead of guessing.
- PID is not part of canonical socket identity and listener evidence lacks process `create_time`, so
  the current process/listener Candidate remains low confidence.
- Per-listener Candidate timeline detail, background reconciliation, retention, cross-machine signed
  packaging, service installation, Decision/Policy, response execution, notifications, advanced
  detection packs, and web/desktop UI remain unimplemented. AI remains removed from the roadmap.
- No Incident policy was added or changed; the low-confidence score-5 Candidate still does not
  automatically create an Incident.

## Cross-machine Podman compatibility hotfix

Status: implemented after a clean Fedora 44 installation exposed the portability defect.

- Qualified the PostgreSQL image as `docker.io/library/postgres:17-alpine`. Rootless Podman with
  enforced short-name resolution can now pull it non-interactively instead of failing because no
  registry can be selected without a TTY.
- Added a foundation regression check that rejects a return to the ambiguous short image name.
- A separate local `.env` may move `POSTGRES_HOST_PORT` and `DATABASE_URL` together when port 5432
  is already occupied; the existing system PostgreSQL service does not need to be stopped.
- Slow first-time dependency downloads now have a 15-minute setup budget instead of the previous
  fixed five minutes. A setup timeout becomes a bounded launcher failure with a clear diagnostic
  and cleanup rather than leaking a Python `TimeoutExpired` traceback.
- Local regression verification after this change: API `109 passed` with all 17 PostgreSQL tests on
  an isolated migrated database, agent `47 passed`, launcher `53 passed`; Ruff format/check, strict
  mypy, Docker/Podman Compose validation, foundation checks, and whitespace validation passed.
- Remote Fedora verification remains incomplete: PostgreSQL became healthy on
  `127.0.0.1:55432`, but the slow-network launcher retry was stopped when the remote host became
  unavailable and cross-machine testing was deferred.

## Data Retention Foundation

Status: implemented and verified. Development deletion remains intentionally unapproved/unapplied.

- Added immutable retention policy version 1 using server-controlled `Event.ingested_at`: 24 hours
  for opt-in resource/network observations, 7 days for `system.status`, and 30 days for known
  process/network transitions. Unknown event types fail closed and are not automatic targets.
- Added aggregate database/type status and dry-run reports without loading raw payloads or secrets.
- Protected direct Candidate/Incident Event evidence and Detection-mediated source Events. Apply
  deletes only expired standalone Detections and Events, in transactions capped at 1,000 Events.
- Added Alembic `0006_event_retention_index` over `(event_type, ingested_at)`.
- Added `aegisx data-status`, `aegisx prune --dry-run`, and confirmed
  `aegisx prune --apply --yes`. Read-only commands do not take the long-running launcher lock;
  apply does. PostgreSQL is stopped only when the maintenance invocation started it.
- Added [the new-user CLI manual](aegisx-cli-manual.md). Retention remains explicit/manual; no
  local-first storage, scheduled deletion, realtime collector, response, AI, or new UI was added.
- Development read-only proof on 2026-09-12 reported a 307,279,539-byte database with 431,488
  Events, 35,241 Detections, 6 Candidates, 3 Incidents, and 8 protected Events. The fixed-time
  dry-run found 409,309 deletable Events and 33,258 standalone Detections; 2 expired Events were
  protected. No apply command or data deletion was run.
- Full verification: API `127 passed` with all PostgreSQL tests enabled, including forced
  Event-delete failure proving the current Detection/Event batch rolls back atomically; agent
  `47 passed`; launcher `59 passed` with isolated state. API, agent, and launcher Ruff format/check
  and strict mypy passed on 56, 16, and 7 source files. Alembic current/heads and
  `0006 -> 0005 -> 0006` round trip passed. Docker Compose and Podman Compose config validation,
  foundation validation, and `git diff --check` passed.

## Local Telemetry Journal Foundation

Status: implemented and verified on the feature branch.

- Replaced delivery-only endpoint storage with SQLite schema v2 at the existing
  `$AEGISX_AGENT_STATE_DIR/outbox.sqlite3` path. Each normalized Event is committed before network
  delivery with a global sequence, canonical JSON, priority, byte size, SHA-256 checksum, and
  `PENDING` delivery state.
- Server acceptance/duplicate acknowledgement changes the local row to `ACKED`; isolated permanent
  rejection changes it to `QUARANTINED`. Both retain the Event locally. Network failure leaves it
  `PENDING` for ordered idempotent retry.
- Added atomic v0 migration. A failed migration leaves the legacy file untouched and enters
  delivery-only degraded mode: existing valid rows can drain, but new telemetry collection stops so
  the system cannot pretend coverage is complete.
- Added local policy version 1: acknowledged BULK data is retained at least 24 hours, OPERATIONAL 7
  days, and SECURITY 30 days. `PENDING`, `QUARANTINED`, `UNCLASSIFIED`, and not-yet-expired rows are
  not automatic prune targets. Logical quota pressure uses the same eligibility rules and never
  silently evicts protected evidence.
- Added bounded coverage gaps for storage limit, storage write failure, local clock regression, and
  legacy migration failure categories. An atomic private `coverage-gap.json` sidecar preserves a
  bounded warning when SQLite cannot record it directly.
- Added aggregate status, per-row checksum verification, dry-run/apply retention, and top-level
  commands: `aegisx local-data-status`, `aegisx local-verify`,
  `aegisx local-prune --dry-run`, and `aegisx local-prune --apply --yes`. These commands do not need
  Docker, Podman, API, or PostgreSQL.
- Isolated offline two-cycle CLI demo: 4 Events remained `PENDING`, `local-verify` checked 4/4 as
  valid, local dry-run found 0 eligible rows, and the exact temporary state directory was removed.
- This milestone does not implement selective sync, realtime/eBPF collection, local Detection,
  Decision/Policy, Response/blocking, AI, notifications, or a new UI. The checksum detects accidental
  corruption but is unsigned and is not claimed to be tamper-proof.
- Full verification: API `127 passed` against an isolated PostgreSQL database, agent `84 passed`,
  and launcher `67 passed` with isolated state. API/agent/launcher Ruff format and check passed;
  strict mypy passed on 56/19/7 source files. Alembic `current` and `heads` both reached the single
  `0006_event_retention_index (head)`. Docker and Podman Compose config, foundation validation, and
  `git diff --check` passed.

## 2026-11-14 — Dropper Lát 0: host preflight BLOCKED, chưa native acceptance

- Branch `spike/dropper-file-write-host`, từ main `0737d952031d`; không commit/merge.
- [CODE CÓ] Hook nhánh `design/ransomware-file-evidence` (`62d1ec491d1d`),
  `components/ebpf-helper/bpf/file_writes.bpf.c:33–118`: chỉ successful synchronous
  `vfs_write`, không có open/create/rename Events. `src/file_identity.rs:57–64`
  chỉ nhận ext4 identity; raw capture trên FS khác vẫn **chưa kiểm chứng**.
- [ĐÃ COMMIT] Hook cũ đã commit ở nhánh trên; phiên này chưa commit thay đổi nào.
- [ĐANG BẬT/CHẠY THẬT] Sensor mới: TẮT, không attach. `findmnt` thực tế:
  `/tmp tmpfs tmpfs`; `/var/tmp` nằm trên `/ /dev/nvme0n1p3[/root] btrfs`.
  BTF đọc được; `CapPrm=0`, `CapEff=0`, `CapAmb=0`; unprivileged_bpf_disabled=2.
- [ĐÃ TEST] Chỉ preflight quyền: `BPF_MAP_CREATE: errno=1 EPERM (Operation not permitted)`;
  không load/attach program, không tạo workload. `bpftool feature probe kernel` exit255
  vì thiếu quyền full-probe; danh sách quyền full-probe **không phải** đề nghị cấp tất cả.
- Ma trận kết quả: open/create/rename = không được hook cũ hỗ trợ (source);
  write trên tmpfs/Btrfs = CHƯA ĐO do thiếu quyền, không được ghi “FS không hỗ trợ”.
- Helper đã cài có cap_bpf,cap_perfmon=ep, nhưng không chạy collector file-write này;
  quyền file đó không truyền sang shell/probe. Không sửa hoặc mượn helper để vượt gate.
  Probe `examples/file_writes_native.rs:82–110` bị khóa VM; không bỏ khóa để chạy host.

Lệnh tự kiểm chứng quyền (x86_64; map nếu tạo được sẽ đóng ngay, không attach):

```bash
findmnt -no TARGET,SOURCE,FSTYPE -T /tmp
findmnt -no TARGET,SOURCE,FSTYPE -T /var/tmp
python3 -B - <<'PY'
import ctypes, errno, os, platform
assert platform.machine() == 'x86_64'
attr = (ctypes.c_uint32 * 7)(2, 4, 8, 1, 0, 0, 0)
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
fd = libc.syscall(ctypes.c_long(321), ctypes.c_int(0), ctypes.byref(attr), ctypes.c_uint(ctypes.sizeof(attr)))
if fd >= 0:
    os.close(fd); print('BPF_MAP_CREATE: OK; fd closed; hook capture NOT tested')
else:
    e = ctypes.get_errno(); print(f'BPF_MAP_CREATE: errno={e} {errno.errorcode.get(e)} ({os.strerror(e)})')
PY
```

Giới hạn: chưa build probe host riêng, chưa có native write evidence/FS identity proof;
không chạy lại full test suite vì chỉ ghi progress và dừng tại gate quyền, **không tuyên bố
test hiện có pass**. Không đổi code/consent/capability/service; dirty changes cũ giữ nguyên.
Rollback branch (giữ docs/dirty changes): `git switch design/dropper-vertical-slice`.
Lát tiếp theo cần quyết định: tiếp tục **Lát 0**, người dùng chọn cấp quyền có giới hạn
cho host-only probe được review trước, hoặc dùng disposable VM ext4; không tự cấp quyền.
VM chỉ giảm rủi ro/thu hẹp FS, không tự khắc phục quyền và không thêm open/rename hook.

### Lát 0 tiếp — chuẩn bị host probe để người dùng review, chưa chạy native

- [CODE CÓ] `scripts/spike/host_file_write.py`, `host_file_write.c`, `README.md`:
  prepare/build riêng hai sandbox, lọc TGID+directory fd trong BPF; một program-load
  syscall, không auto-loader/phụ lifecycle, không sửa helper/service/consent/adapter.
- [ĐÃ COMMIT] Chưa. [ĐANG BẬT/CHẠY THẬT] Sensor mới chưa bật, không cấp quyền.
- [ĐÃ TEST] Chỉ build/ELF inspect và metadata self-test offline (BPF_loads=0).
  Lệnh tái lập, quyền tối thiểu và output minh họa: `scripts/spike/README.md`.
- Native attach/capture/tmpfs/Btrfs metadata và cleanup Ctrl+C: CHƯA ĐO, chờ output
  do người dùng tự chạy. Q1/Q2 được in riêng; mismatch metadata không được coi PASS.
- Dừng ở Lát 0. Không sang Lát 1; full API/agent/helper suite không chạy lại ở lượt này.

### Lát 0 — native output do người dùng chạy/dán, 2026-11-14

- [CODE CÓ] Probe host điều chỉnh scope, giữ metadata reader của nhánh phụ; không
  phải proof binary nguyên bản/CO-RE portable. [ĐÃ COMMIT] Chưa commit phiên spike.
- [ĐANG BẬT/CHẠY THẬT] Một chương trình fexit/vfs_write đã attach trong lần chạy
  tạm của người dùng; output báo worker đã reap và đóng unpinned BPF fds. Không
  bật sensor thường trực, không sửa service/helper/consent. Không tự chạy lại BPF.
- [ĐÃ TEST — người dùng thực thi] SHA256 binary khớp bản chuẩn bị:
  `0d9674dcdae234074ff17ba2c51fa8a328dd448e711cbcc535b4556256e009d1`.

| Profile | Q1 attach/write | Q2 dev/inode/fs magic | Bằng chứng |
|---|---|---|---|
| /tmp tmpfs | PASS, 2 Events write8/write4 | PASS | oracle/event dev0:49, inode400, magic0x1021994 |
| Btrfs dưới home | PASS, 2 Events write8/write4 | FAIL riêng dev | oracle0:43/event0:35; inode5946560 và magic0x9123683e khớp |

Counters selected=4, produced=4, ring_lost=0, read_errors=0, limit_suppressed=0;
unexpected_events=0. Chỉ là một fixture/lần chạy, không chứng minh lossless tổng quát.
Output `CLEANUP=PASS`; kiểm tra read-only sau đó xác nhận cả hai sandbox không còn.
Chưa test Ctrl+C/timeout native, không có phép liệt kê BPF độc lập sau run.

Nguyên nhân source-level: `file_writes.bpf.c:83,107–108` ở nhánh F đọc/decode
`inode->i_sb->s_dev`, không bảo đảm bằng userspace `st_dev`. Btrfs có device identity
theo subvolume: [Linux v6.8 btrfs_getattr](https://github.com/torvalds/linux/blob/v6.8/fs/btrfs/inode.c#L8187-L8188)
ghi đè `stat->dev` bằng `BTRFS_I(inode)->root->anon_dev`. Cơ chế này giải thích
mismatch; chưa đối chiếu source đúng build kernel7.2.8, không giả nhận đó là source host.
Không phải lỗi mất capture, decode bit major/minor hay filesystem magic được chứng minh.

Kết luận: không cần VM để chứng minh attach/basic write trên hai FS đã thử; file
identity chưa đạt trên Btrfs, adapter vẫn từ chối cả hai FS tại `file_identity.rs:57–64`.
Chưa sửa reader/adapter/oracle, không đổi expected0:43 thành0:35 để làm test xanh.
Đề xuất còn trong Lát 0: tách semantics sb_dev/stat_dev và kiểm chứng Btrfs-aware
identity (subvolume scope/inode reuse), trước khi duyệt Lát 1. Không hardcode0:35→0:43.
