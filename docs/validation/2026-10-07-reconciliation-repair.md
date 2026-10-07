# Realtime reconciliation repair — 2026-10-07

Verdict: repaired race passes deterministic regression, two fresh safe-host runs, and concurrent
full API/PostgreSQL suite load verification. This is not a malware-detection benchmark.

## Defects and repair

The old coordinator awaited a polling scan inside HEALTH handling. A visible process could have
its valid FORK queued behind that HEALTH, so comparison reported a false gap before reading it.
The regression test first failed with `REALTIME_RECONCILIATION_MISMATCH`, then passed with the
repair. A related EXIT-during-scan regression also failed before its repair.

Snapshots now run concurrently with ingestion. After completion, the coordinator waits for a
previous HEALTH at/after the snapshot's boot-clock completion time, then freezes the next HEALTH's
produced count. This extra ordering matters: native helper counters are sampled **before** its
heartbeat timestamp. Comparison runs once consumed >= that finite watermark. FIFO lifecycle
packets preceding HEALTH have been committed locally before ACK. Future records need not stop.
There is one pending task, a four-heartbeat deadline, and cancellation/gather on session shutdown.
Timeouts fail closed with progress metadata; mismatch logs record counts/watermarks without payloads.

An initial attempted repair required produced == consumed. The real-host run started
`2026-10-07T00:41:17Z` while full API tests generated process load and found a reconciliation timeout.
All 127 fixture Events still persisted, but a coverage gap made that run fail. It was rejected, not
called successful. Its unmodified private report is
`$HOME/.local/state/aegisx/safe-validation-20261007T004117Z.json`.

EXIT no longer erases the snapshot baseline/start evidence before an in-flight scan is compared.
Review caught that simply retaining PID-only evidence would excuse a reused PID's missing FORK.
The regression first demonstrated that false negative, then passed after matching kernel start
nanoseconds against Linux `/proc` start ticks, using internal snapshot boot time and CLK_TCK.
Exactly one retained incarnation must match. Missing metadata or multiple same-tick matching
incarnations cannot pass as known starts. Complete scans prune ended evidence; helper sessions reset
their trackers. No canonical Event identity, Event schema, Detection/Correlation/Incident policy,
helper privilege, wire protocol, or database migration changed.

## Fresh safe-host results

The final-code run started `2026-10-07T00:48:28.646645Z` and completed at
`2026-10-07T00:49:49.736890Z`. Script exit: **0**.

- 11/11 harmless fixture groups passed; 127 lifecycle Events, all local checksums/ACK states and
  backend payloads verified; zero thread Events.
- Zero new coverage gaps. Every sampled runtime state was Enhanced realtime healthy, lost=0.
- Long loopback listener: one opened and one closed Event; one low/score-5 Detection and one
  low-confidence score-5 Candidate. No high/critical benign Detection or linked Incident.
- 0.1-second listener: zero network Events, confirming that network telemetry remains polling.
- Denied `setuid(0)` was enforced by the OS, not blocked/detected by AegisX. Harmless encoded Python
  and temporary-file rename fixtures prove capture only, not malware/ransomware detection.
- Actual reconciliation completion logs include required/consumed 963 at sequence 972 and
  required/consumed 1318 at sequence 1335. No degraded/timeout/mismatch log occurred during this run.
- Native installed-helper proof independently passed 128 short processes, zero reported ring loss,
  capability drop, thread filtering, and owned-helper shutdown/forced-kill cleanup. Measured proof
  CPU: 0.000 seconds at tick precision; RSS: 5344 KiB. These are measurements, not performance SLAs.

Private mode-0600 result:
`$HOME/.local/state/aegisx/safe-validation-20261007T004828Z.json`.

The second final-code run, `2026-10-07T00:50:18.024040Z` to
`2026-10-07T00:52:05.350019Z`, ran alongside all 193 API/PostgreSQL tests. Both exited **0**.
Again: 11/11 fixture groups, 127 Events, local/backend equivalence, zero thread Events, zero new
gaps, healthy-only sampled runtime, and a single low/score-5 Detection/Candidate. Its private
mode-0600 artifact is `$HOME/.local/state/aegisx/safe-validation-20261007T005018Z.json`.
The running session completed additional reconciliations at sequence 3482 (watermark 3440),
sequence 3783 (3733), and later sequences through 6313 (6215), without degradation.

Historical failed evidence in the [October 6 report](2026-10-06-safe-host-validation.md) is retained.
The host stack was started/restarted only for these tests; existing journal/backend data was not
reset or pruned. Fixture processes/directories are owned and cleaned up; sockets are loopback-only.

## Automated verification

- Agent: 207 passed, including queued FORK, slow scan without blocked journal/ACK, stale HEALTH,
  finite watermark under continuous arrivals, missing FORK, timeout with committed evidence, EXIT
  during scan, PID reuse, start-tick boundaries, ambiguous starts, and unavailable identity metadata.
- API: 193 passed with dedicated `aegisx_realtime_test` PostgreSQL database (not development data).
- Launcher: 95 passed with an isolated agent state directory.
- Agent/API Ruff formatting/check, strict mypy (29/57 source files), diagnostic script, migration
  current/heads at `0007_realtime_process_identity`, Docker/Podman Compose config, and whitespace
  checks passed. No migration is required by this repair.
- Independent read-only code review found no remaining Critical/Important blocker after PID-reuse
  and diagnostic-completion findings were fixed.

Reproduce while ordinary-user Enhanced monitoring is healthy:

```bash
uv run --project apps/agent python scripts/reproduce-realtime-reconciliation-race.py
uv run --project apps/api python scripts/validate-realtime-safely.py
scripts/test-realtime-helper.sh /usr/libexec/aegisx/aegisx-ebpf-helper
```

The diagnostic must exit 0 only after durable capture and completed reconciliation, not merely
after starting a background task.

## Remaining limitations

- `/proc` comparison is tick precision; a same-PID incarnation within the same tick can collapse
  into the existing polling baseline. Canonical realtime Event identity remains full nanoseconds.
- psutil may cache absolute create times. A changed boot/wall-clock basis during/between scans can
  fail the conservative identity bridge; it must cause a gap rather than fabricate a start.
- Snapshot access failures do not establish completeness. Sustained ingest overload can exhaust
  the finite deadline or kernel ring; gaps/fallback remain valid required behavior.
- Backend delivery is still batched; realtime kernel capture does not imply instantaneous UI or
  backend visibility. Network/system collection still polls and can miss short-lived activity.
- Actual malware/exploit, credential-transition/file-operation detection, attack blocking, AI,
  response execution, and endpoint isolation were not added or tested as implemented capabilities.
