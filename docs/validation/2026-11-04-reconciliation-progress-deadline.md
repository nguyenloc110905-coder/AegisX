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
- API, launcher, migrations and PostgreSQL were not rerun for this agent-only patch; no backend,
  event schema, launcher, helper binary, or database changes. Native proof stops at journal, not
  a newly claimed full HTTP/PostgreSQL run.

## Limits and activation

This verifies the reproduced finite-backlog timeout, not indefinite throughput, all machines,
all failure modes or malware detection coverage. Before a watermark is frozen the original scan
budget still applies. A blocked awaited write/ACK is not forcibly cancelled by this receive-loop
deadline. Such blocking and existing shutdown warning remain separate operational limitations.

No rules, scores, Incident semantics, response, AI or UI added. The fixed agent wheel was installed
only in the disposable VM. Main/daily installed agent is not updated. Helper unchanged means no
new helper capability grant or consent is needed for this coordinator-only fix; release integration
and ordinary agent update/restart must occur before daily operation benefits.
