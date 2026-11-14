# Behavior Detection v2 — bounded acceptance, 2026-11-14

Worktree: `.worktrees/behavior-detection-v2`, branch `feature/behavior-detection-v2`,
base `a65f3a8`. Host Linux, ordinary user. No VM, sudo, real malware, external
target, destructive command, new helper, or response execution used.

## Actual native collection → PostgreSQL

At2026-11-14T03:27UTC, started the new safe Bash/Python fixtures with75-second
ceilings. Each made a real127.0.0.1 connection; its receiver sent zero bytes into
the shell. Used real `psutil.Process(...).as_dict` observations for exactly the
two owned target PIDs plus a benign `sleep`, through production `ProcessCollector`
and `collect_once`. Selection was intentionally scoped to owned PIDs, not a claim
that the daily system-wide agent or eBPF reconciliation path was deployed/tested.

The production client wrote to its private SQLite journal before HTTP delivery
to an ephemeral loopback API on18081. API used the dedicated PostgreSQL database
`aegisx_behavior_v2_test_20261114` in the existing container, not daily evidence.
Readback used a separate PostgreSQL session and relational evidence joins.

Device: `f7ad8ef1-d30d-46a5-869a-b395434d4c76`.

| Native target | PID | Event UUID | Detection readback | Incident |
|---|---:|---|---|---|
| Bash loopback socket shell + history suppression | 92508 | c52d5380-c473-4f13-ad77-36bca4d9ca76 | BASH_SOCKET_SHELL_V1=90; SHELL_HISTORY_DISABLE_V1=35 | 7532988a-ebb7-4647-942e-731a45dcd6da;100 |
| Python socket-backed shell stdio | 92511 | b89e93b6-b204-4f92-9794-eed721aca901 | PYTHON_SOCKET_SHELL_V1=95 | e8e1e568-956e-476c-b25c-cd96a827ea9d;95 |
| Benign sleep | 92513 | 40eb1c33-f373-4fb1-a424-1a6aa042677c | zero | zero |

Both Incidents persisted OPEN/UNDETERMINED with exactly one Candidate and one
source Event, and respectively two/one Detection associations. Initial run:
accepted3,duplicates0,queued0,evicted0,quarantined0. Unchanged second collection:
accepted0,duplicates0,queued0. This verifies snapshot deduplication, not merely
server duplicate-event rejection. Both fixtures were interrupted through their
normal Ctrl+C cleanup path; output confirmed cleaned_up, and the benign owned
process was terminated/reaped. No command was sent over either socket.

The fixture's own `detection_verified=false` is retained: backend verification
was a separate readback, not a success flag fabricated by the fixture.

## Regression and failure checks

- Strict command completeness, identity,64argv/4096character schema gates.
- Rule matching/nonmatching, echo/help/comment/quoted-token controls.
- Review reproduced then fixed Bash stderr-only/overridden/quoted-FD false
  positives and malformed `dd` operands; no destructive command executed.
- Policy parser reused strict observation schema after65argv regression.
- Repeated/same-dimension evidence cannot inflate risk; independent evidence may
  raise already-strong risk by10 to the100 cap.
- HTTP/PostgreSQL synthetic metadata tests create95/100 Incidents; exact replay
  leaves Incident versions/risks unchanged. Forced Incident failure preserves
  Event, Detection and Candidate with no Incident.
- Cache-write PermissionError after a real SQLite enqueue leaves journal evidence
  queued and permits re-observation; later successful persistence deduplicates.

An initial full integration run had826pass/1failure/1private-report skip: the
console global-count test saw two test Devices left by the first, failing version
of the new test (wrong registration-response key before its cleanup block).
The response key was fixed, only those exact two owned test Device UUIDs were
removed from the dedicated database, and final verification uses a second fresh
dedicated database `aegisx_behavior_v2_verify_20261114`. This was not a production
count defect or a daily database reset.

## Scope limits

Only two new patterns have this fresh native end-to-end proof. Other rules use
synthetic predicate/persistence tests. No comprehensive malware-family or false
positive rate claim. Commands may change argv, hide behavior, use unsupported
syntax, or finish between snapshots. Existing realtime process capture does not
make snapshot argv matching realtime. Scores prioritize evidence, not probability;
high scores create review cases, not a malware attribution or blocking decision.

Full-suite/lint/type/migration results are recorded in the final progress entry.

## Final verification

- API full stable source: **854 passed,1 skipped**,124.83s. All configured
  PostgreSQL integration/query tests ran; one existing test requires a private
  native VM credential report and remains skipped. A preceding clean full run
  also passed854/1; the final run includes readable Vietnamese Incident rendering.
- Agent: **436 passed,5 native opt-in skips**,6.16s.
- Launcher (unchanged source compatibility check): **255 passed,1 native opt-in
  skip**,28.61s.
- Safe loopback fixture unittest suite: **3 passed**,2.454s after final formatting.
- API Ruff check/format:123 files; strict mypy:69 source files, no issues.
- Agent Ruff check/format:74 files; strict mypy:32 source files, no issues.
- New fixture scripts: Ruff check/format pass. Git diff whitespace clean.
- Existing Alembic revisions upgrade a fresh dedicated PostgreSQL database to
  `0008_realtime_check_names`; current and heads agree. No new migration.
- `podman compose --env-file .env.example config --quiet`:exit0.
- Ephemeral API18081 was stopped after readback; socket is no longer listening.
  Existing daily systemd service was left running its original source.

One intermediate full run failed the settings-alias unit test because the harness
exported DATABASE_URL while that test deliberately overrides AEGISX_DATABASE_URL.
The existing alias precedence was correct; the harness now exports only
AEGISX_TEST_POSTGRES_URL for pytest. No application configuration semantics changed.
The final full run is green with that isolated test configuration.
