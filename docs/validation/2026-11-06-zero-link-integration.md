# Zero-link execution rule integration — 2026-11-06

## One bounded delivery

Integrates reviewed candidate `d7f4be8` onto main `1bcc54e`. Exactly one additional default rule:
`EXEC_ZERO_LINK_FILE`, execution category, severity low, contribution10. Complete realtime
process identity and strict available v2 kernel final-file context are required; regular file
type32768 and link_count0. Unknown/unavailable/v1/coerced data do not match. HTTP rejects malformed
v2 raw scalar types before normalization can erase them; historical v1/no-provenance is unchanged.

Zero links can mean anonymous or legitimately unlinked execution, not malware, deletion intent,
original script identity or privilege exploitation. Exact source Event UUID is the evidence link.
No migration, backfill, historical rescore, device risk aggregate, new collector/helper/permission,
Incident policy, sequence rule, Response, AI or UI is included. `5895ec6` sequence work is not merged.

## Native proof and fresh stored-evidence readback

Native capture was run November4 on Ubuntu24.04.5/kernel6.8.0-147-generic/ext4, ordinary UID1000,
guest768MiB, with independent provenance consent and helper SHA256
`6205c2343e511caaa582ad8eb588df518dca1aa7604d3754856f3b6bf2bf6cc6`.
The native lab candidate was `2084024`, subsequently documented by `f48c1e4`.
Integrated `exec_file.py` and `schemas/event.py` have no diff against that proof revision.
No fresh kernel capture or VM launch is claimed on November6; the user's8GB host was not burdened
with another VM run. Optional daily-host provenance remains OFF and its helper unchanged.

Read-only PostgreSQL lab checks repeated on November6:

| Native source Event | v2 link_count | EXEC_ZERO_LINK_FILE detections |
| --- | --- | --- |
| c42301d2-b600-5659-94e5-4fd6a2aa86af, linked FD | 1 | 0 |
| 72e4b88c-2f15-5825-9d38-c8ce57fa1c10, unlinked FD | 0 | 1 |
| 9662a2cd-5f79-59f9-8922-9ded91be692d, linked execveat FD | 1 | 0 |
| b8b76a66-6e23-5b9a-8540-d58fc003a0d4, unlinked execveat FD | 0 | 1 |

Both positive Detections are low/10 and reference exactly their source Event. Native report checks
included valid final-file metadata, lost0 for that bounded run, exact journal reopen, local/HTTP
idempotent replay and backend metadata/evidence readback. Those original native results are not
new runtime measurements today. The native fixture suite also covered normal/fast/repeated exec,
shebang/interpreter/symlink/hardlink and failed exec; no new malware-family coverage is inferred.
The combined lab report's credential sequence is not part of this rule integration.

Private supporting artifacts:
`~/.local/state/aegisx-lab/lowmem-20261104/artifacts/provenance-native.json` and
`native-backend-verification.json`. Broader historical lab report can be inspected with
`git show f48c1e4:docs/validation/2026-11-04-low-memory-vm-results.md`.
No credential, token or raw unrelated telemetry is committed here.

## Fresh verification

- API full suite:545passed,1explicit private credential-native-report skip,159.76s, using dedicated
  PostgreSQL17 database `aegisx_zero_link_merge_20261106`, not the daily or native-evidence DB.
- Agent:418passed/5explicit native opt-in skips; launcher255passed/1installer-native opt-in skip.
- Ruff check/format and strict mypy pass: API119formatted/64typed source files,
  agent72/31, launcher32/14. No Rust/helper source changes; no fresh Rust test claim.
- Independent integration reviewer: no Critical/Important/Minor findings;204 tests across the new
  rule, existing execution and provenance v1/v2 passed independently. Host activation and future
  response policies are not certified by that review.
- Documentation conflicts were only concurrent progress/map additions. Both historical sections
  retained; stale native-pending/current-main statements updated with explicit checkpoint dates.

The current user's manual edit must remain unstaged after integration; no unrelated user document
is part of this task. Runtime registry activation is a separate service restart, not something
proved by unit tests or receipt state. Do not enable privileged optional capture automatically.

## Main integration and runtime checkpoint

Merge commit `8b3463c` is on local main. The complete API/PostgreSQL suite was rerun from main
against another dedicated database `aegisx_zero_link_final_20261106`:545passed/1explicit private
native-report skip in140.87s. This is the verified merged code, not a targeted-only replacement.
Agent, launcher and helper trees have no diff against the previously checked main foundation.

Daily `aegisx.service` was restarted to load the registry. New service PID63227, agent PID63493,
API readiness200 and fresh REALTIME_HEALTHY/lost0/delivered heartbeat were observed; readiness
confirmation took41.05s including startup wait. Registry includes exactly the new zero-link rule
alongside the previous execution rules; no sequence rule. A restart interrupts capture, not a
zero-downtime guarantee. Helper, capabilities, optional settings and evidence were not reset.

Daily provenance is still OFF, therefore this host does **not** gain zero-link coverage merely
because the rule is registered. Positive native acceptance remains the explicitly opted-in
Ubuntu fixture proof above. No silent consent enablement or historical backfill was performed.
The existing manual edit was temporarily stashed by exact commit, restored cleanly after merge,
and remained the same one-line unstaged edit. Three other user documents retained their hashes.
Dedicated lab PostgreSQL stopped; no VM started; no GitHub push.

## Completion boundary

One rule only. No more detection packs are prerequisites for starting the human-confirmed CLI
response design requested next. A low-severity match is not an automatic Incident or authorization
to kill, block, isolate, delete a file, or grant extra capabilities. If provenance is OFF, legacy,
unknown or unsupported, this rule has no runtime coverage; absence of matches is not a clean bill.
