# Persistence observation worker — development component

Date: 2026-10-20. Branch: `feature/persistence-observation-worker`.
Base: `d36dab0` on `feature/persistence-process-observer`.

Only adds an owned, ordinary-user worker around the existing process reader. No
service installation, new privileges, public CLI command, rule, baseline/schema,
Incident change or full sandbox acceptance is introduced.

## Why another process

The direct procfs reader checks its deadline before/after syscalls. That can reject
a late result, but cannot interrupt a syscall blocked inside that same process.
`capture_with_worker(...)` moves those reads into a separate child so the caller
can stop waiting and request that **its own worker** be killed. It never signals
the process being observed.

```text
validate invoking IDs / selection / absolute deadline
  -> own Python -I worker, fixed module, clean environment, no inherited FDs
     -> existing pinned procfs reader -> bounded JSON on private stdout pipe
  -> nonblocking bounded receive -> require successful worker exit
  -> decode/version/schema/selection checks -> typed ProcessEvidence
finally: confirm owned worker cleanup, close pipe
```

## Contract and failure handling

- Reuse the same real/effective/saved UID/GID, supported ABI and selection checks
  in parent and worker. Root/set-ID Python is refused before parent spawn. No
  sudo, shell, arbitrary executable or caller-selected filesystem roots.
- One absolute monotonic deadline, at most two seconds from initial validation,
  includes normal worker startup, reads, pipe receive, exit and result checking.
  It is never reset per read. Parent reads nonblocking with readiness/time checks.
- Worker stdout is capped at 1 MiB plus one detection byte. Excess output,
  malformed/duplicate/extra fields, wrong version, embedded NUL metadata or
  mismatched selected PID/start/group fail closed. Truncated JSON or valid JSON
  without a successful worker exit is not accepted.
- Result fields retain the direct reader's byte/count limits and namespace/FD
  shape. This is structural acquisition validation, **not** the post-handoff
  capability/profile verdict or complete installed-sandbox proof. The immutable
  return type remains `ProcessEvidence`, never the installer's proof digest.
- Worker failures/stderr are not exposed as raw telemetry or OS diagnostics.
  Result data travels only over the private pipe and is not logged/persisted here.
- Success, failure, deadline and catchable interruption enter owned-child
  cleanup: close the pipe and confirm reap, or report explicit uncertainty. If
  still live, only that unreaped Popen child receives SIGKILL; the observed PID
  is never a cleanup target. The Popen subclass also cleans a child created before
  constructor interruption. Parent SIGINT is temporarily blocked across spawn and
  handle transfer, then the original thread signal mask is restored inside the
  cleanup boundary. This avoids losing ownership on an ordinary Ctrl+C.
- Cleanup has a separate 250 ms wait budget. If kill/reap is unconfirmed,
  `ObservationCleanupError` retains the actual Popen handle for controlled later
  inspection/cleanup. Interruption during kill/wait/pipe close also produces this
  owned failure rather than a bare interrupt with a lost handle. This is an
  explicit failure, not claimed cleanup success.
- After its module startup and validation, the worker arms a kernel SIGALRM
  self-termination timer before metadata reads, explicitly unblocking inherited
  SIGALRM (and startup-deferred SIGINT). This also bounds normal running
  work if the parent later crashes; it does not cover startup before arming.

## Honest timing limits

This is a parent-enforced running-worker deadline, **not a hard realtime OS
guarantee**. Process creation/exec startup may itself stall before Popen returns;
OS scheduling, memory pressure or an uninterruptible kernel task may delay kill
and reap. If cleanup cannot be confirmed, report that failure and keep its owned
handle. Parent SIGKILL/power loss before the child self-timer is armed is not
certified by this component. Full installed acceptance still needs its separate
whole-service/cgroup lifetime proof; no timeout or service guarantee is weakened.

The reader's namespace/pidfd pins close when capture finishes. These returned
samples are not live handles or cryptographic attestation; future complete proof
orchestration must retain its own selected process identity and verify freshness.
Missing permission to inspect the privileged helper still fails closed. This
worker does not solve privileged metadata access or make root Python acceptable.

## Verification

Tests use an owned harmless socket-waiting target and real worker subprocesses.
They cover genuine kernel capture, silent/partial/stdout-closed/hung workers,
output flooding, malformed or conflicting records, interrupt cleanup, explicit
unconfirmed cleanup, startup refusal and the worker's independent self timer.
No malware, privilege changes, host configuration writes or service installs.

Independent review reproduced three important edge cases: interruption during
Popen construction, interruption during cleanup, and an inherited blocked alarm.
Regression tests failed before repair and pass afterward; an additional real
SIGINT test covers deferred handle transfer and restoration of the parent mask.
Final verification: **305 launcher tests passed**, including **31 worker tests**
and **31 direct observer tests**. Ruff format/check, strict mypy (15 source files)
and Git whitespace checks passed. API, agent, native and PostgreSQL suites were
not rerun: those components and database contracts are unchanged.

The shared budget validator also fixes the earlier oversized-integer deadline
diagnostic: reject the small allowed numeric range before floating conversion,
so that case now raises the ordinary refusal exception before I/O (RED→GREEN).

Development tests from this checkout:

```bash
uv run --project tools/launcher pytest tools/launcher/tests/test_persistence_observation_worker.py tools/launcher/tests/test_persistence_process_observer.py -q
```

This checkpoint does not finish Task 2. Trusted unit/binary selection, authorized
privileged acquisition, actual mount/filter/peer/source/admission checks, installed
cleanup/rollback acceptance and explicit installation consent remain required.
Tasks 3–6 stay gated. See [branch map](development-branches.md).
