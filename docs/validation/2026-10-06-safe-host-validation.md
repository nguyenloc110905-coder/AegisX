# Safe host validation — 2026-10-06

Overall verdict: **not a full pass**. Process capture worked for every fixture, but the run recorded
a reconciliation coverage gap. Malware/privilege-escalation detection is not implemented.

## Scope and conditions

The user's already-running AegisX stack was used on Fedora Linux
`7.1.9-200.fc44.x86_64`. No user service was stopped, root permission granted, firewall changed,
external host contacted, or actual malware/exploit executed. Fixtures used owned temporary files,
small bounded child-process workloads, and `127.0.0.1` listeners. All fixture directories and
children were cleaned up; normal telemetry evidence remains in the journal/backend.

The final real-host scenario run started at `2026-10-06T02:39:22Z`. Native-helper load proof was
performed separately against the same installed helper. Database queries were read-only and scoped
to the local device, run window, exact fixture PIDs, or loopback ports.

## Observed results

| Scenario | Capture result | Security interpretation |
|---|---|---|
| Short `/usr/bin/true` | 3 lifecycle Events | Ordinary process evidence |
| Bounded burst of 32 short processes | 96 Events, all expected incarnations | No proof of attack |
| Shell followed by exec | 1 start, 2 exec observations, 1 exit | Interpreter-chain assessment absent |
| Harmless Base64-decoded Python `pass` | 3 lifecycle Events | Encoded-script detection absent; arguments are not captured by realtime |
| Owned executable copied into temporary directory | 3 lifecycle Events | Temporary-path execution assessment absent |
| Unprivileged child attempts `setuid(0)` | 3 lifecycle Events; OS denied; exec UID unchanged | AegisX does not collect the attempted syscall or continuous credential transitions |
| Create/rename 16 owned temporary fixture files | 3 lifecycle Events | File-operation/ransomware detection absent |
| Python process with 8 threads | 3 process Events; zero thread lifecycle Events | Process-leader filtering worked |
| SIGTERM sent only to an owned child | 3 lifecycle Events; persisted signal 15 | Correct exit evidence |
| Benign listener lasting 75 seconds | Process lifecycle plus exactly 1 opened and 1 closed Event | Exactly 1 low/score-5 `LISTENER_OPENED` Detection; 1 low-confidence score-5 Candidate; zero linked Incidents |
| Listener lasting 0.1 seconds | 3 process Events; zero network Events | Network polling blind spot confirmed |

The 11 process fixture groups produced **127 Events**. Each tested PID had one start and one exit,
the required exec observations, one canonical kernel identity, and consistent kernel-time ordering.
All 127 persisted local Events had valid SHA-256 payload checksums, were `ACKED`, and matched the
API data semantically. The API normalizes ISO UTC `+00:00` to `Z`; this is equivalent time data.
No high/critical Detection or linked Incident was created for these benign fixtures.

Measured timestamp-to-persistence delay on this run (not an SLA):

- Local journal: median **1.005040 s**, max **1.682875 s**, min **0.000560 s**.
- Backend persistence: median **19.231 s**, max **19.264 s**, min **5.342 s**.

Event-driven kernel capture does not imply instant backend visibility. Delivery is still batched;
the console adds its own refresh interval. These figures apply only to this workload/host and the
existing UTC clock projection.

## Failure and reproduction

The run recorded one `REALTIME_RECONCILIATION_MISMATCH` gap:

- Event: `579b0fa7-fc72-55a3-9674-f882953cf20a`.
- From `2026-10-06T02:40:48.461982Z` to `2026-10-06T02:40:58.918794Z` (about 10.46 seconds).
- Runtime observations included healthy, polling fallback, and starting states; it recovered to
  realtime. Reported ring loss stayed zero in the sampled status observations. This does not prove
  that all host activity was captured throughout the gap.

There is a deterministic ordering defect in the current coordinator:

1. On a HEALTH message, `_process_message` awaits a polling snapshot.
2. A process may start during that snapshot, with its valid FORK still queued behind HEALTH.
3. The snapshot contains the process, but `RealtimeSnapshotReconciler` has not processed FORK yet.
4. The comparison immediately declares a mismatch and triggers fallback even though the record
   was queued and not lost.

The safe in-memory reproducer returned **exit 1** with the queued FORK intact; processing that
same FORK afterward successfully journaled its Event. This proves the ordering defect. The actual
host gap does not record mismatched PIDs or a snapshot watermark, so attributing that individual
gap solely to this race remains an inference rather than a proven trace.

This validation does **not** modify or suppress gap semantics. A repair should synchronize the
snapshot and lifecycle stream and address exit/zombie snapshot ambiguity; simply ignoring
mismatches or removing the warning would hide potential evidence loss.

## Reproducible commands

With the ordinary user's Enhanced agent already running:

```bash
uv run --project apps/api python scripts/validate-realtime-safely.py
scripts/test-realtime-helper.sh /usr/libexec/aegisx/aegisx-ebpf-helper
uv run --project apps/agent python scripts/reproduce-realtime-reconciliation-race.py
```

The race reproducer uses development test fixtures and no actual helper/network/process workload.
Exit 1 is deliberate while the defect reproduces. The host harness also returns nonzero when
coverage gaps or other required checks fail; it must not be presented as a malware benchmark.

Private mode-0600 artifacts on this host:

- `/home/nguyenloc/.local/state/aegisx/safe-validation-20261006T023922Z.json` — original result,
  including an overly strict string-equality journal comparison.
- `/home/nguyenloc/.local/state/aegisx/safe-validation-20261006T023922Z-audited.json` — separate
  audited result correcting only UTC representation equality; preserves the coverage-gap failure.

The first attempted run captured fixture evidence but failed to save its report because the
validation script used unsupported `Path.open(opener=...)`. That harness bug was fixed, and the
full fixture run was repeated. Original evidence was not deleted or fabricated.

## Additional verification and release boundary

- Full API suite with dedicated PostgreSQL integration: **193 passed**.
- Full agent suite: **193 passed**. The current unit suite misses the newly reproduced race.
- Native supported-host helper proof: 128 processes, zero reported ring loss, 0.030 seconds helper
  CPU, 5256 KiB RSS, effective-capability drop, thread filtering, graceful shutdown and forced-kill
  cleanup passed for the proof's own helper processes.
- Validation script Ruff format/check and Git whitespace checks passed.

No Incident policy, Event model, Detection pack, privilege boundary, or response execution was
changed. This is a successful bounded capture test with a real operational failure and confirmed
coverage/detection limitations, **not** evidence of malware detection or attack prevention readiness.
