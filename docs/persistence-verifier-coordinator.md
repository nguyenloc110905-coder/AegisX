# Ordinary-user Persistence verifier coordinator

2026-10-21 checkpoint, branch `feature/persistence-verifier-coordinator`, base
`2d516ff`. This is part of native-verifier plan Task 2, **not complete installed
acceptance**, an installer enable path or new Persistence detection coverage.

## Implemented boundary

`tools/launcher/src/aegisx_launcher/persistence_verification.py` adds:

- `decode_acquisition`: strict bounded duplicate-free JSON, exact version/profile,
  expected collector/verifier hashes, canonical boot identity and boottime interval.
  It maps native samples through the existing `validate_process_boundary`, checks
  unit/InvocationID/MainPID coherence, admission inode/mount identity, the complete
  fixed private-view graph, safe flags and source/view inode identities.
- `AcquisitionProof`: a typed **partial** observation, never the string digest the
  installer accepts. Unavailable sources remain explicit; they are not complete
  empty scans. A supplied report alone cannot establish its privileged provenance.
- `InstalledVerifier.acquire(confirmed=True)`: an ordinary-user library operation
  for an already installed trusted release. It checks fixed artifact paths and
  runtime dependencies, authenticates sudo separately through the terminal, then
  starts the fixed native command with `sudo -n` and a clean environment. It does
  not install files, accept passwords/target selectors or run Python as root.
- Private coordination: READY before collector connect; OBSERVE and pure evidence
  validation before the normal snapshot request; FINISH plus terminal control EOF;
  FINISHED plus native-output EOF and successful owned-wrapper exit. Observed target
  processes are never signaled. Clock budgets include transport and parsing and
  do not reset for each read or frame.
- Aggregate native output bound 4 MiB including framing, bounded snapshot response,
  strict nonce/phase checks and nonblocking private-pipe/socket transfers. Socket
  parents and actual peer UID are checked; an ordinary-user peer is not root proof.
- `AcquiredSession`: partial proof plus a **raw bounded** collector response. The
  response is JSON/framing validated, not the agent's full typed domain decoder.
  It must not advance a baseline, emit an Event or enable installation.
- `VerificationCompletionUnknown`: retains the owned Popen handle and inherits the
  existing transaction no-rollback contract. A lost FINISHED, timeout, malformed
  session or interruption after privileged startup must preserve recovery state,
  even if the sudo wrapper has exited. No speculative kill/rollback occurs.

These library operations are not wired into the public CLI. No installed-host
operation was executed during this checkpoint. Local real subprocess/pipe/socket
tests use only owned **unprivileged** fixtures; installer tests use a temporary
prefix and fake only external privileged tools/systemd while doing real file I/O.

## Remaining mandatory work

### Typed snapshot continuation — 2026-10-23

`InstalledVerifier.acquire_snapshot(root, confirmed=True)` now preflights the
prepared agent interpreter with a bounded `--check` readiness handshake before
any privileged acquisition. Missing decoder modules or dependencies refuse before
sudo/native startup, not after a privileged scan. After the existing
native session has completed FINISH/EOF/reaping, it launches only the fixed
`aegisx_agent.persistence.acceptance` module as the ordinary user, in isolated
Python mode (`-I -B`) with no inherited Python path or caller module selectors.
Launcher runtime dependencies remain stdlib-only. Prepare the ordinary agent
environment with `uv sync --project apps/agent`; this is not a root operation.

The module uses the SAME strict `SnapshotResponse` decoder as `PersistenceClient`,
not a copied launcher schema. It binds every scope to the acquired boot and native
interval, including actual response-receive time recorded before FINISH. An
unavailable source cannot become an empty complete scope. Raw configuration bytes
remain absent from telemetry. Decoder errors never print raw payload or Pydantic
input details. Private expectation input is at most4KiB, payload at most4MiB,
summary at most4KiB; a separate10s BOOTTIME budget covers ordinary-user decoding.
This does not extend the collector8s or native12s lifetime. Only the owned
ordinary-user decoder may be killed/reaped on its failure, never sudo/collector.

`ValidatedSession` combines typed snapshot observations with completed acquisition.
It deliberately has no installer `report_sha256` or PASS. Native acquisition plus
valid domain data still does not prove multi-connection admission, unauthorized
peer rejection or all installed acceptance cases. No baseline/Event/receipt/boot
activation follows from this method. The old raw `acquire()` remains explicitly
partial for its existing callers.

There is intentionally no `VerifiedAcceptance` or digest-returning `verify()` yet.
Those require the full installed acceptance suite, not a list of caller-supplied
PASS booleans. Outstanding checks include complete typed snapshot validation,
legitimate scan and guarded denial proof for the selected trusted release,
multi-connection admission persistence, safe source replacement/freshness and
service lifetime/cleanup. The acquisition path cannot prove these merely by
seeing Seccomp=2 or a root socket peer.

Receipt v2, new consent/lifecycle CLI, real installer integration and full
repository/installed-host verification remain pending. The user approved the
2026-10-22 compatibility amendment and scoped installation/test. Its implementation
adds report/profile2 policy evidence: only strict/no-drop-ins or the exact reviewed
override, with pinned identity/hash and exact effective service settings. Report1
is no longer accepted by the current decoder. These observations are still partial;
they do not substitute for full acceptance. Original Tasks3–6 remain gated.

Independent checkpoint review found and the repair pass fixed a recovery-boundary
bug: final signal-mask restoration could replace the unknown-completion exception.
Four fault-injection regressions first failed, then passed after restoration and
constructor-owned process transfer were put inside the recovery boundary. A real
temporary-file installer regression also checks that public acquisition interrupted
at this point preserves the old receipt, lock and backups.

The three Minor findings from this checkpoint were addressed on 2026-10-22:
public acquisition preserves the private completed-initialization rejection,
unavailable sources still require the fixed private-root node type, and all owned
process waits recalculate BOOTTIME between at most 50 ms wait slices. Delayed
success is refused. A confirmed rejection may roll back, while restoration or
completion uncertainty still retains recovery protection. This does not make
scheduling/kernel stalls hard realtime or complete the acceptance gate.

See the [current gate audit and policy decision](validation/2026-10-22-persistence-acceptance-gates.md)
before changing host compatibility behavior.

## Local checks

From this worktree (no sudo or host install):

```bash
uv run --project tools/launcher pytest tools/launcher/tests/test_persistence_acceptance.py tools/launcher/tests/test_persistence_verification.py tools/launcher/tests/test_persistence_transaction.py -q
```

Final checkpoint verification: launcher **341 passed**, native debug **99 passed,
2 ignored**, Ruff check/format **30 files**, strict mypy **16 source files** and
whitespace checks passed. No installed-root test, API/agent/PostgreSQL/Compose or
fresh native release verification was run here; native production source is
unchanged from `2d516ff`.
