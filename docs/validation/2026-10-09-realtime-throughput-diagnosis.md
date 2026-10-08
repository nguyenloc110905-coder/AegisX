# Realtime throughput diagnosis — 2026-10-09

Status: confirmed bottleneck repaired; automated checks, independent review and
final-code harmless host acceptance passed on 2026-10-09 local time.

## Evidence

The preceding execution-pack run recorded a reconciliation timeout with required
produced watermark 2279 and consumed 2100. This does not itself identify the sole
cause, and a longer timeout would not establish reliable capture capacity.

Current coordinator processes each lifecycle message with a one-Event
`enqueue_batch`, then ACKs only after durable journal commit. The async adapter
serializes operations and moves SQLite work to a thread. It avoids event-loop
blocking but still waits for each write before proceeding.

`LocalTelemetryStore.enqueue` checks payload quota using
`SELECT COALESCE(SUM(payload_bytes), 0) FROM local_events` for every append.
This scans retained ACKED evidence as well as the actual pending backlog.

Read-only inspection of the real endpoint journal (65,567 rows):

- SQLite EXPLAIN shows `SCAN local_events` for payload SUM.
- Pending/quarantine counts use the existing delivery-state covering index.
- 100 repeated SUM queries: median 16.805 ms, maximum 231.044 ms.

Controlled scratch-store probe, same production LocalTelemetryStore implementation,
100 one-Event appends after seeding and acknowledging retained history:

| Retained rows | Append median | Append maximum |
|---:|---:|---:|
| 100 | 0.115 ms | 0.211 ms |
| 20,000 | 5.136 ms | 12.326 ms |

Scratch stores were cleaned up; the live journal was only read. No host malware,
root grants, pruning of real evidence, source code modifications or service restarts
were performed during this diagnosis. Measurements are machine/run-specific, not
an accepted throughput SLA or proof that all timeout causes have been eliminated.

## Approved bounded repair

Remove the per-Event full payload scan via a connection-local exact usage cache,
validated inside the existing write transaction. Detect other-connection commits
with SQLite data_version, and same-connection changes with total_changes.
Recalculate on invalidation, start/restart, rollback or maintenance mutations;
publish new usage only after a successful append commit using the version observed
while holding the write transaction. Do not publish a post-commit external version
against a pre-external-write payload value.

Preserve payload/backlog limits, retention, immutable Event IDs, local checksums,
ordering, synchronous FULL durability, durable-before-ACK, finite reconciliation
watermark and existing coverage-gap behavior. No persistent schema/counter,
protocol change, larger timeout, batch-ACK redesign or privilege expansion.

Acceptance requires tests for repeated appends without full SUM scans, duplicates,
conflicting payload rollback, external-connection writes, quota exhaustion,
pruning, gap reports and reopening. Repeat before/after scratch measurements and
safe host capture under bounded load; run full agent and API/PostgreSQL suites.
The user approved this bounded repair. Source changes are in
`apps/agent/src/aegisx_agent/local_store.py`; tests are in
`apps/agent/tests/test_payload_usage_cache.py`.

## Review correction: incoming retry versus quota pruning

An expired ACKED Event could be counted as an existing incoming duplicate, then be
deleted by automatic quota pruning, then be reinserted by the same batch. This changed
its ACKED state and understated admitted bytes even before this repair; caching would
also preserve the incorrect value for later writes. Review reproduced the scenario.

Quota pruning now skips all incoming batch IDs, and the incoming gap-report Event ID.
Other eligible expired ACKED rows may still be pruned; if none can safely make enough
space, admission fails with the existing bounded storage-gap behavior. Explicit prune
policy is unchanged. Regression verifies ACKED preservation, an alternate eligible
row being pruned, exact usage and rejection of the subsequent over-quota batch.

## Fresh verification

- Agent: 218 passed (11 new cache/quota tests), Ruff format/check and strict mypy passed.
  Tests cover one full payload scan across sequential appends/duplicates; retained ACKED
  quota; real external-writer invalidation; own/external prune; partial-write rollback;
  deferred-FK COMMIT failure; restart; external commit immediately after ours;
  gap-report insertion; and automatic prune/input duplicate overlap.
- API with dedicated PostgreSQL: 246 passed; Ruff/mypy passed (58 source files).
- Isolated launcher: 95 passed; Ruff/mypy passed (9 source files).
- Alembic current/heads: single 0007 head. Docker/Podman Compose config passed.
- Real endpoint `aegisx local-verify`: valid=true, 70,789 Events checked,
  no bad sequence/category. No live evidence was pruned/reset for this verification.
- Independent read-only review accepted the repaired diff, no remaining findings.

Same scratch workload after cache repair:

| Retained rows | Median before | Median after | Maximum after |
|---:|---:|---:|---:|
| 100 | 0.115 ms | 0.115 ms | 0.188 ms |
| 20,000 | 5.136 ms | 0.123 ms | 7.155 ms |

About 42x faster median at 20,000 rows in this run. The first append after invalidation
still pays for a full scan; maximums and disk sync latency are not zero. This is not
a promised production SLA. No timeout/ACK/durability setting was relaxed.

## Real-host acceptance

First artifact: `~/.local/state/aegisx/safe-validation-20261008T222036Z.json`.
All 11 harmless fixture groups passed, all 127 lifecycle Events matched local checksums,
ACK and backend payloads; zero thread Events and zero gaps. Alongside full API tests,
the session retained healthy lost=0 observations. Expected low signals: temporary
exec low/10 and listener opened low/5; one low-confidence listener Candidate.
No high/critical benign result or claim of malware/privilege-escalation coverage.

After the quota-prune correction, the local stack was restarted to load final source.
Final artifact: `~/.local/state/aegisx/safe-validation-20261008T222406Z.json`.
Again all 11/11 groups and 127 lifecycle Events passed, local checksum/ACK/backend
equivalence passed, zero thread Events and zero new coverage gaps. Expected low
exec/listener signals and low-confidence listener Candidate were retained for review.
The concurrently running final API/PostgreSQL suite passed 246/246. The latest live
coverage-gap timestamp remained the historical `2026-10-08T21:44:57.717341Z`.
Owned fixture files/children were cleaned up; the live evidence was preserved.

## Limits

The cache is an optimization, not attestation or evidence. Recalculation on ACK/prune
or another writer still has history-size cost, while pending-backlog count and fsync
still consume resources. Persistent hardware/capture/API overload and quota exhaustion
can still produce honest coverage gaps. These runs do not prove every timeout cause
resolved, power-loss endurance, malicious-tamper resistance, indefinite high-rate load
or malware-family coverage. No detection expansion, blocking, AI or privilege change.
