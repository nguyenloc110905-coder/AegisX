# Daily realtime integration and journal hotpath — 2026-11-06

## Integration boundary

Merged the reviewed reconciliation fix into local main as `a6c73a5`
(`1512dcf` code, `bb37988` previous verification). A real daily-host acceptance test then exposed
another retained-history hotpath problem. Fixed it separately as `bc2c234`, merged as `64f8810`.
No new rules, schema, permissions, retention durations, quota, Incident behavior or response added.
No remote push in this task. Already-merged task worktrees/branches were cleaned up; commits remain
reachable from main. Other feature/test worktrees were not merged or removed.

The installed ordinary-user agent imports source directly from this checkout. No reinstall,
helper replacement, sudo, new consent or change to optional component flags was necessary.
Service `aegisx.service` was gracefully restarted to load each integrated fix. A restart interrupts
capture: queued but not yet journaled kernel records cannot be claimed preserved across shutdown.
Existing committed evidence was not manually deleted, reset, vacuumed or rewritten.

## Actual daily-host problem and bounded fix

After the first restart, service was running but initial acceptance did **not** pass: three harmless
`/usr/bin/true` PIDs did not have complete visible native evidence within the harness's80s budget.
Agent sampled around93% CPU, retained journal physically about597MiB, logical payload268435275
bytes (near the unchanged256MiB quota). A newly committed Event lagged its timestamp by roughly80s.
These observations do not establish that the fixture Events were permanently lost; the attempt
was not counted as a pass or silently replaced with an increased timeout.

Source diagnosis and real SQLite regression identified:

1. Delivery ACK/quarantine changed `total_changes`, invalidating otherwise unchanged payload-byte
   cache. Interleaved delivery/append scanned retained payload bytes repeatedly. Read-only measurement
   of one daily-journal SUM took0.239s and EXPLAIN showed a full table scan; this is one sample.
2. Quota eviction used `fetchall()` for every eligible expired row although one incoming Event might
   need only one row removed. This becomes especially costly when the retained journal is full.

Fix preserves an **already valid** cache only after successful metadata-only commit. Validation
uses `data_version` and `total_changes` while holding `BEGIN IMMEDIATE`; the pre-COMMIT external
version remains the fence so another writer immediately after COMMIT cannot bless stale usage.
Stale caches and failed writes retain conservative invalidation. ACKED history still consumes
quota. Supported schema has no payload-mutating UPDATE triggers; arbitrary external triggers are
not a supported extension to this metadata-only assumption.

Quota eviction now iterates the existing ordered cursor, stops after sufficient eligible bytes,
and closes the cursor before DELETE. Priority order, oldest-first order, incoming duplicate
protection, pending/quarantine protection, eligibility and exact quota arithmetic are unchanged.
It does not promise constant cost when many protected/ineligible rows genuinely must be considered.
Ordinary existing automatic retention remains enabled; this task did not run manual prune.

## Regression and independent review

- Before fix: two interleaved ACK/quarantine tests failed with4 SUM scans instead of1; the5000-row
  quota test failed with46000 SQLite VM instructions against a10000-instruction bound.
- After fix:18 cache tests pass, including external writes before and immediately after delivery
  COMMIT. Existing failed UPDATE/COMMIT, rollback, retention, duplicate and integrity cases pass.
- Full agent on merged result:418passed,5explicit native opt-in skips; Ruff/format72files and
  strict mypy31source files pass.
- Full API with dedicated real PostgreSQL suite DB:486passed,1private native-report skip;
  launcher255passed,1installer-native skip, on preceding merge `a6c73a5`. API and launcher
  source are identical after the agent-only journal fix. Their Ruff/format and strict mypy pass.
- Compose validation, foundation script and committed-range whitespace checks pass.
- Independent read-only reviewer: no Critical/Important/Minor findings; cache suite18 and
  combined local-store/cache40 passed independently. Host performance was explicitly not certified
  by the reviewer; native host acceptance below was performed separately.
- Whole dirty-working-tree whitespace check also reports pre-existing trailing Markdown spaces
  in the user's modified realtime spec. That unrelated file was not edited to make the check green.

Daily database was never used for migration/integration tests. Dedicated lab PostgreSQL container
was stopped after the suite; no VM was started for this task.

## Actual daily-host native acceptance

Installed helper remains SHA256
`31e139de08cd8c83a51d21066ca069c112ead8688bc198f4086b89cf86c3f2d2`,
with unchanged `cap_bpf,cap_perfmon`. Optional credentials and exec provenance remain OFF;
legacy credential-unknown runtime is not advertised as active credential coverage.

After loading both fixes, new agent PID42068 and service PID41780 were observed. Three sequential
harmless true processes, PIDs42262/42263/42264, produced all9 native start/exec/exit Events.
All selected payload hashes verified and all9 reached local ACKED delivery state. A read-only
daily PostgreSQL transaction independently found all9 original UUIDs and matched source, type,
PID, boot ID, process-start nanoseconds, kernel-event nanoseconds and Event timestamp.

The harness completed in52.21s including startup wait. The selected startup fixture's Event→journal
delays were10.898–11.057s: **not a low-latency guarantee**. A healthy advisory heartbeat and a zero
reported loss counter alone do not prove low latency or absence of all missing activity.

The bounded follow-up after startup used three further sequential true processes, PIDs43398,
43400/43401. All9 native Events passed hash checks and became ACKED. Their Event→journal delay
was0.001631–0.125591s. Harness completion22.06s includes waiting for delivery, **not capture
latency**: capture and remote delivery are distinct stages. All18 Events from both passing fixtures
were independently found in daily PostgreSQL with0 Detection matches scoped to their source IDs.
Do not reinterpret this small benign sample as a latency SLA or broad false-positive certification.

Normal-host observation lasted66.01s:33distinct heartbeat updates from the same PID, all healthy,
lost0, delivery reported delivered. Actual logs in the same helper session also confirmed repeated
complete reconciliations (consumed477/883/1263/1632/2014 reached their finite watermarks), rather
than treating the heartbeat alone as reconciliation proof. No timeout/degraded message was found
in the inspected post-restart interval. This remains a bounded observation, not a long soak test.
The finite VM backpressure regression remains the separate November4 proof, not a repeated native
VM run here. This host test uses harmless fixtures only, not malware, exploitation or sustained load.

Private scripts/reports live under
`~/.local/state/aegisx-lab/lowmem-20261104/artifacts/`:
`daily-reconciliation-smoke-20261106.{py,json}`,
`daily-reconciliation-steady-smoke-20261106.{py,json}` and
`daily-reconciliation-soak-20261106.{py,json}`.
No token, private key or raw unrelated telemetry was committed to this report.

## User changes preserved

Four existing dirty/untracked documents were backed up to
`/tmp/aegisx-main-integration.VJMwHD/` and their SHA256 values remained identical after both merges:
CLI manual, original realtime design spec, deployment questions and submission roadmap.
They remain unstaged/uncommitted; they were not included in merge commits or this report commit.

## Remaining limitations

No sustained-throughput/latency certification, malware-family coverage claim, new rule release,
Response/blocking, AI, UI, new packaging, or privilege grant. Startup latency remains a measured
limitation; operational acceptance is bounded by the explicit tests above, not production readiness.
The already accepted detection candidate branches are still separate work awaiting integration.
