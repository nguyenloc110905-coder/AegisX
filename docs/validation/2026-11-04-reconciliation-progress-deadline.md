# Reconciliation progress deadline — 2026-11-04

## Scope and root cause

Branch `fix/realtime-reconciliation-drain`, based on main `7e1d6b8`.
The fixed four-heartbeat reconciliation deadline could expire while the ordered socket was
delivering lifecycle records and SQLite was still committing them. HEALTH is in-band and can
trail those records. This is an agent deadline bug, not a demonstrated kernel notification defect.
The observed128-record lag in earlier investigation was not the ACK window: the helper window
is10000; send batches are64. No Rust change is warranted by this evidence.

## Contract

- Freeze the existing post-snapshot produced watermark; keep the drained HEALTH comparison.
- Count successfully committed lifecycle records per helper session, resetting at session start.
- A commit at/below that finite watermark renews an unexpired deadline by four heartbeat intervals.
- Later records, credentials, control messages, failed writes and expired deadlines do not renew it.
- Commit before ACK, identity, snapshots, loss reporting, fallback, permissions and wire ABI unchanged.
- A late successful commit remains durable and acknowledged but cannot excuse an expired fence.

## Native A/B

Disposable Ubuntu24.04.5, kernel6.8.0-147-generic, ext4, ordinary guest user, real CO-RE helper,
real coordinator and FULL/WAL SQLite journal. VM768MiB; host cgroup capped at1GiB, no cgroup swap.
Daily host services/helper/config/evidence untouched. VM powered off after artifacts collected.

Both runs used300 sequential `/usr/bin/true` processes, heartbeat1s, required mode, reconciliation
every heartbeat, socket send buffer4096, and intentionally delayed each journal enqueue by15ms.
This is controlled benign backpressure, not real malware or an unrestricted stress test.

| Result | Old installed agent | Fixed wheel |
| --- | --- | --- |
| Coordinator failure | REALTIME_START_FAILURE | none |
| Committed lifecycle Events | 235 | 900 |
| Targets missing any lifecycle Event | 222/300 | 0/300 |
| Final reported consumed / produced | 201/900 | 900/900 |
| Fixed-run HEALTH loss | — | zero throughout |
| Coverage gaps | failure recorded | none |
| Journal reopen matches committed evidence | yes | yes |

Both snapshots were complete. Fixed-run HEALTH consumed advanced73,137,201,...841,900 while
produced stayed900. Completion22.06965s includes artificial per-write delay and is **not** a
production latency measurement. Old committed235 Events remained intact; this patch prevents
that premature abort, not retroactively recovers old missing Events. Credential gap during old
session teardown is not separate proof of a credential collector bug. Old unread-packet shutdown
also emitted HelperProtocolError; shutdown protocol behavior is not changed here.

Same helper SHA256:
`6205c2343e511caaa582ad8eb588df518dca1aa7604d3754856f3b6bf2bf6cc6`.
Fixed wheel SHA256:
`4ad58b3dea61af8190d7053ccf6c526227de01b130b5a44e0dced8e2e2624f85`.
Installed guest coordinator and tested source both SHA256:
`ee38227ba916ec928e3093be536de4c625d978b1445b0becab48958454523b10`.
Wheel version remains0.1.0; version alone does not identify this fix.

Private local artifacts (not release payloads):
`~/.local/state/aegisx-lab/lowmem-20261104/artifacts/` contains
`coordinator-pressure-native.py`, `coordinator-pressure-{old,fixed}.{json,sqlite3,log}`,
`drain-fixed-wheel/` and regression logs. Initial SCP brace-pattern copy failed because SFTP
did not expand braces; explicit file copies succeeded before VM shutdown.

## Verification

- Agent suite:411passed,5declared native opt-in skips. Native A/B above run separately.
- Coordinator regressions:28passed, independently rerun in read-only review.
- TDD: active-prefix regression failed before fix; prior-session parameter failed before reset;
  expired-write regression failed before deadline guard. Removing finite-prefix guard made its
  negative test fail; guard restored. Logs retained in private artifacts.
- Ruff check and format:72files clean. Strict mypy:31source files clean.
- Unchanged helper `cargo test --jobs1`:43passed,1native ignored, bounded768MiB build cgroup.
- `git diff --check` clean. Independent review:0Critical/Important/Minor findings.
- At the original November4 checkpoint, API/launcher/PostgreSQL were not rerun. The November6
  follow-up below closes that verification gap; no backend, schema or helper changes were needed.

## Follow-up: actual HTTP / PostgreSQL replay — 2026-11-06

Same fix commit `1512dcf`, no additional production changes. The900 Events captured on November4
were read from the copied VM journal in SQLite read-only mode, including payload SHA256 checks.
This is a **native-journal replay**, not a claim that the guest network pipeline or native kernel
capture was rerun on November6.

A bounded220MiB loopback Uvicorn service imported this worktree's API source, using real HTTP
on127.0.0.1:58040 and the existing160MiB PostgreSQL17 lab container on127.0.0.1:55441.
Two new dedicated databases separate destructive migration/integration tests from journal replay;
daily PostgreSQL5432, API8000, endpoint journal, helper and receipts were not modified.
Registration uses an explicitly labeled replay device, not an additional actual machine.

- Eighteen batch requests across two passes,100 Events per request: first pass accepted900,
  duplicates0; second pass accepted0, duplicates900.
- PostgreSQL readback:900 unique original UUIDs,300 starts,300 execs,300 exits. Event timestamps,
  source, severity hint, metadata, schema and process data all matched the API's existing canonical
  representation. All900 promoted PID/boot-ID/start-nanoseconds/event-nanoseconds matched originals.
- Original journal timestamps inside `data` spell UTC as `+00:00`; existing API Pydantic serialization
  spells UTC as `Z`. The first harness incorrectly required raw string equality and failed after
  ingestion/replay had succeeded. Traced to `_map_event`'s existing `model_dump(mode="json")`,
  not data loss. Corrected harness compares actual time values and exact canonical JSON, including
  all other fields. First failed-attempt database retained; no production code changed to satisfy it.
- Benign result:0 Detections,0 CorrelationCandidates,0 Incidents for these900 Events under this
  branch's default engine. This is one benign fixture, not a broad false-positive-rate claim.
- Copied journal SHA256 unchanged before/after:
  `da42c65601c30bf49dee4e426fe90a14ab6754f63481d0060b7a58fa28259117`.

Private reproducible harness/report:
`~/.local/state/aegisx-lab/lowmem-20261104/artifacts/drain-http-readback-20261106.{py,json}`.
The script refuses overwriting its report, requires a fresh dedicated replay DB and keeps tokens
in memory only. Initial PostgreSQL readiness check ran before startup completed; second check
confirmed readiness before database creation. No failure was hidden as a successful test.

Fresh verification on November6:

| Check | Result |
| --- | --- |
| API full suite, dedicated real PostgreSQL | 486 passed,1 private native-report opt-in skip |
| Integration-marked subset included above | 52 passed,1 skip,53 collected |
| Agent full suite | 411 passed,5 explicit native opt-in skips |
| Launcher full suite | 255 passed,1 explicit installer-native opt-in skip |
| Ruff check / format: API, agent, launcher | clean;117 /72 /32 formatted files |
| Strict mypy: API, agent, launcher | clean;63 /31 /14 source files |
| Alembic current / heads | 0008_realtime_check_names, single head |
| Fresh replay database upgrade | all8 migrations applied |
| Integration migration tests | included, dedicated disposable suite DB |
| Podman Compose config / foundation / whitespace | passed |

The unchanged Rust tests and native A/B remain the November4 evidence above, not fresh reruns.
Lab API and PostgreSQL stopped after validation; VM never started for this follow-up. Dedicated
lab databases and original artifacts retained. Daily installation unchanged; branch not merged/pushed.

## Limits and activation

This verifies the reproduced finite-backlog timeout, not indefinite throughput, all machines,
all failure modes or malware detection coverage. Before a watermark is frozen the original scan
budget still applies. A blocked awaited write/ACK is not forcibly cancelled by this receive-loop
deadline. Such blocking and existing shutdown warning remain separate operational limitations.

No rules, scores, Incident semantics, response, AI or UI added. The fixed agent wheel was installed
only in the disposable VM at that checkpoint. Main/daily agent was not yet updated. Helper unchanged means no
new helper capability grant or consent is needed for this coordinator-only fix; release integration
and ordinary agent update/restart must occur before daily operation benefits.

Later update: local main integration and actual daily-agent restart were performed on November6;
the host also required a separately tested journal hotpath fix. See
[daily integration results and remaining latency limitation](2026-11-06-daily-realtime-integration.md).
