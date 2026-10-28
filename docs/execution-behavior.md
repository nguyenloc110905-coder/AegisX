# Execution Behavior Pack — bounded first slice

## Separate optional credential signal

The experimental credential branch adds `EFFECTIVE_UID_ZERO_TRANSITION` (low/10)
from complete `process.credentials_changed`/`process_ebpf_credentials` facts only.
This is not inferred from an exec path, executable name or a failed setuid syscall.
It requires nonzero→zero EUID in the same initial user namespace, with complete task
identity and matched commit timestamps. Authorized tools are not automatically
allowlisted by name and legitimate matches remain low. No Incident/block policy.
Existing execution-path rules and lifecycle-only opt-in behavior are unchanged.

## What it detects

These are deterministic context signals, not malware verdicts. They only evaluate
`process.exec_observed` from `process_ebpf` with a complete kernel process identity,
valid PID/UID and an unambiguous absolute reported path.

| Rule ID | Match | Severity | Score |
|---|---|---|---:|
| `EXEC_TEMP_PATH` | Nonzero observed UID executes via `/tmp/`, `/var/tmp/`, `/dev/shm/` | low | 10 |
| `EXEC_TEMP_PATH_UID0` | Observed UID 0 executes via the same prefixes | medium | 20 |
| `EXEC_FD_PATH` | Exec path uses `/dev/fd/N` or `/proc/{self,thread-self,positive PID}/fd/N`, optionally followed by path components | low | 10 |

The two temporary-path rules are mutually exclusive, so a UID-0 exec is not counted
twice. FD execution stays low even with UID 0. Scores are internal heuristic
contributions, not percentages or probabilities. There is no new device risk aggregate,
correlation strategy, Incident promotion policy or response action.

## Evidence and interpretation

```text
eBPF EXEC -> validated process.exec_observed -> new Event UUID
  -> event-type rule registry -> pure independent rule evaluations
  -> Detection (rule, severity, score, reason, source Event UUID)
  -> Event + Detection transaction -> PostgreSQL -> existing terminal console
```

Rules check only the reported invocation path, not an inode, file signature, resolved
filesystem location, command arguments or file contents. No path is resolved on the
server. Dot components, relative paths, empty/repeated slash components, control/format
characters and incomplete identity are deliberately rejected rather than guessed.
The canonical incarnation is device + boot ID + PID + process start time in nanoseconds;
kernel event time must not precede its start. PID must fit a positive signed 32-bit
value. The current helper reports real UID (`real_cred.uid`), not effective UID.
It does not prove a previous-to-current credential transition or host-root capability,
and a setuid program with nonzero real UID does not satisfy the UID-0 rule.

Legitimate compilation, installers and FD-based launchers can match. Every reason
explicitly says legitimate software may do this and this is not proof of malware.
UID 0 is not proof of privilege escalation. FD syntax is not proof of memfd, anonymous
memory, reflective loading or fileless malware. The source label is authenticated client
telemetry, not a cryptographic attestation of kernel capture.

Reasons have a bounded path excerpt, keeping the existing PostgreSQL 2048-character
reason limit safe; the complete path remains in the source Event. Both the relational
`source_event_id` and `evidence_event_ids` reference that Event. A retry of the same
Event UUID does not re-evaluate or duplicate its Detection. Separate real execs remain
separate evidence; console grouping reduces display noise without deleting them.

Existing transaction boundaries are unchanged. Detection exceptions fail ingestion;
Correlation/Incident-only failures remain savepoint-isolated from authoritative evidence.
No migration, privilege expansion, collector change or Incident 6A redesign is required.

## Try it

After restarting the backend/agent on the updated checkout:

```bash
aegisx run
```

The project is CLI-first (no TUI). Read stored matches without starting services:

```bash
aegisx detections --rule EXEC_FD_PATH --limit 20
aegisx fd-summary
aegisx fd-summary --json
```

The FD summary groups by device/persisted severity/score, real-UID context and lexical
FD family, with exact incarnation counts within each group and sample evidence links.
Default24h/max7day half-open UTC window; scans latest20000max/batches500; output200max.
Scan/group truncation is explicit. Groups do not identify an executable or prove
benign/malicious behavior. They do not rescore, suppress, sum risk, or modify evidence.
Missing/malformed/cross-device source evidence remains unclassified/unknown.
See `aegisx-cli-manual.md` for limits and reading each count.

In a second terminal at the repository root, as your regular user:

```bash
uv run --project apps/api python scripts/validate-execution-safely.py
```

This creates an owned temporary copy of `/usr/bin/true`, executes it once, executes
`/usr/bin/true` once through an inherited FD, and compares normal `/usr/bin/true`.
It waits up to 100 seconds for batched persistence, reads PostgreSQL and the local
journal read-only, checks low/score-10 detections, evidence links, local checksum/ACK
and console reads. Temporary files are cleaned up; captured evidence stays available.
The private JSON report path is printed. It never needs sudo, runs malware, downloads
code, attacks another host, grants root, or changes user documents. UID-0 matching is
verified with synthetic Events in the dedicated PostgreSQL integration database only.

## Limits and next gates

- Standard polling cannot supply exec evidence for these rules. Enhanced process capture
  still has loss, reconciliation, throughput and batch-delivery limits. UI refresh is not
  instantaneous backend delivery.
- Relative execs, symlink aliases, truncated/missing filenames and `execveat` with an
  empty reported filename can evade these lexical classifiers. No universal malware coverage
  is claimed; scripts executed by a normal-path interpreter are not inspected.
- Repeated legitimate temporary execution can produce repeated low signals. No allowlist,
  cross-event escalation or temporal rate detector is introduced in this first slice.
- No credentials/syscall changes, persistence, file modification, ransomware, authentication,
  network attack pack, Decision/Policy execution, blocking, AI or new UI is implemented here.

Test coverage lives in `tests/detection/test_execution.py` and
`tests/integration/test_postgres_execution.py`. Verification evidence and operational
observations are recorded in `docs/validation/2026-10-09-execution-behavior.md`.
