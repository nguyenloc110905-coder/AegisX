# Behavior Detection v2 — command evidence and meaningful urgency

This pack adds 22 deterministic rules to the six existing default rules (28
defaults total). It does not install a collector, require more privileges,
execute response actions, or claim malware-family attribution.

## Pipeline and evidence

```text
Existing process snapshot (psutil, bounded argv)
  -> process.command_line_observed / process_snapshot
  -> SQLite journal -> HTTP ingestion -> Event + rule Detections
  -> STRONG_COMMAND_BEHAVIOR_V1 Candidate (score >= 80)
  -> STRONG_COMMAND_POLICY v1 -> OPEN / UNDETERMINED Incident
```

An observation requires `(device, pid, started_at)` and an explicit completeness
flag. Only complete command lines are eligible for these rules. The existing
64-argument / 4096-character limits remain. The agent reuses existing snapshots,
emits new/changed fingerprints, and acknowledges them only after journal enqueue.
The bounded cache persists hashes, not additional copies of argv. Newest process
incarnations are considered first under the existing per-cycle cap.

**These command rules use snapshots, not kernel argv capture.** Existing eBPF
process exec/exit remains realtime, but commands that finish between snapshots can
be missed by this pack. An observed command expresses a concrete invocation
pattern, not proof that every statement ran or that a connection succeeded.
Readable reasons deliberately do not repeat potentially secret-bearing argv;
the original bounded Event remains sensitive evidence.

## Rules and scores

| Rule ID | Points | Severity | Dimension / observed pattern |
|---|---:|---|---|
| BASH_SOCKET_SHELL_V1 | 90 | critical | network_shell: interactive shell with socket redirection |
| BASH_FD_SOCKET_SHELL_V1 | 90 | critical | network_shell: shell stdio bound to an `exec`-opened `/dev/tcp` FD (evasion form) |
| NETCAT_EXEC_SHELL_V1 | 90 | critical | network_shell: netcat execution option names a shell |
| SOCAT_SHELL_V1 | 90 | critical | network_shell: socat EXEC/SYSTEM shell bound to a TCP/SSL address |
| PYTHON_SOCKET_SHELL_V1 | 95 | critical | network_shell: socket + shell with socket-backed standard I/O |
| PERL_SOCKET_SHELL_V1 | 90 | critical | network_shell: socket-backed shell invocation |
| PHP_SOCKET_SHELL_V1 | 90 | critical | network_shell: socket and shell redirection pattern |
| RUBY_SOCKET_SHELL_V1 | 90 | critical | network_shell: TCP socket and shell standard I/O |
| DOWNLOAD_PIPE_SHELL_V1 | 75 | high | staged_execution: download stream piped into shell |
| DECODE_PIPE_SHELL_V1 | 70 | high | encoded_execution: decoded stream piped into shell |
| SHELL_HISTORY_DISABLE_V1 | 35 | medium | defense_evasion: explicit shell-history suppression |
| AUDIT_DISABLE_V1 | 85 | critical | defense_evasion: explicit audit disable invocation |
| SECURITY_TOOL_TAMPER_V1 | 80 | critical | defense_evasion: stopping/killing the agent or auditd/falco, `auditctl -D`, clearing audit logs |
| SETUID_SHELL_V1 | 80 | critical | privilege_configuration: setuid mode requested for known shell |
| RAW_DEVICE_OVERWRITE_V1 | 100 | critical | destructive_command: raw-device overwrite command |
| RECURSIVE_ROOT_DELETE_V1 | 100 | critical | destructive_command: recursive root deletion command |
| STRATUM_MINER_V1 | 60 | high | resource_abuse: recognized miner with explicit Stratum pool |
| SELINUX_ENFORCE_DISABLE_V1 | 85 | critical | defense_evasion: `setenforce 0`/Permissive |
| FIREWALL_DISABLE_V1 | 60 | high | defense_evasion: `ufw disable` or default-ACCEPT policy |
| FILE_IMMUTABLE_SET_V1 | 50 | medium | persistence: `chattr +i` immutable attribute on a path |
| SSH_AUTHORIZED_KEYS_WRITE_V1 | 85 | critical | persistence: write into an `.ssh/authorized_keys` path |
| ROOT_USER_ADD_V1 | 85 | critical | privilege_configuration: account with duplicate UID 0 |

The last five map to behaviors reported for real Linux families — perfctl
(temporary-path profile persistence, immutability), Ebury/Kobalos (SSH backdoor
access), XorDdos (evasion), and classic duplicate-UID-0 backdoor accounts. They
use only existing snapshot argv evidence; they do **not** infer encryption,
credential theft or C2, which need sensors this pack does not add. They currently
have synthetic tests only; native family-capture acceptance is still pending.

The code/tests define exact supported syntax; these are not general-purpose shell
or language interpreters. Help, echo, comment, quoted-token, incomplete and
unrelated-event controls are tested. Unsupported syntax can remain unmatched.
These patterns span techniques used by many tools/families; 22 rules does not mean
22 malware families were tested.

## What the number means

| Score | Operational meaning |
|---|---|
| 0 | No contribution from the supplied covered rules |
| 1–39 | Context; not sufficient for automatic Incident |
| 40–69 | Review the activity |
| 70–89 | High-priority review |
| 90–100 | Urgent review of explicit strong behavior |

### Severity bands: one score, one label (2026-11-14)

Each Detection stores a `severity` label and a numeric `score_contribution`.
A single source of truth, `detection/severity.py::severity_for_score`, maps the
number to the label so the two can never drift, and the incident aggregate
(`services/incident.py::_compute_severity`) uses the identical bands:

| Score | Severity label |
|---|---|
| 0–9 | informational |
| 10–29 | low |
| 30–59 | medium |
| 60–79 | high |
| 80–100 | critical |

This is why dangerous observed behaviors sit at high/critical while the six
context rules stay low: `LISTENER_OPENED` (5) is **informational**;
`EXEC_TEMP_PATH`, `EXEC_TEMP_PATH_UID0`, `EXEC_FD_PATH`, `EXEC_ZERO_LINK_FILE`
and `EFFECTIVE_UID_ZERO_TRANSITION` (10–20) are **low**. Severity is
investigation urgency, not malware probability, and the label is derived from the
score rather than hand-assigned per rule. `test_severity_policy.py` locks the full
spectrum, so any future score or label change is a deliberate, reviewed edit. The
raised labels only re-express scores the pack already assigned (a 90-point reverse
shell is critical); no score was inflated to change a band.

For this policy, take the maximum contribution per independent dimension, then
the maximum dimension. If that maximum is at least 80 and another independent
dimension is present, add 10, capped at 100. Repeated observations and overlapping
same-dimension rules cannot inflate the result.

Examples: history suppression alone = 35, Python socket shell = 95, Bash socket
shell 90 plus history suppression 35 = **100**, not 125. A thousand duplicate Bash
matches remain 90. Destructive command predicates can independently contribute
100. Zero is meaningful only within the supplied covered evidence, not a clean
machine certificate. Scores are urgency under a published policy, not percentage
malware probability. Existing policies/historical records are not rescored.

## Incident creation and failure behavior

Only the new rule set can produce this strategy's Candidate. One source Event
must have valid complete snapshot evidence and risk >= 80. Relationships, device,
process identity, timestamps, score metadata and exact evidence references are
validated again by the promotion policy. A Candidate is unique by strategy,
device and Event. Incidents group by policy/version, device, PID and started_at.
Existing lifecycle windows, advisory locks and frozen-state behavior remain.

The result is **OPEN / UNDETERMINED**: an actionable review case, not an automatic
CONFIRMED_THREAT disposition. Evidence confidence is high for the matched command
pattern, not an attribution statement. Lower scores remain visible Detections.
Event/Detection persistence is authoritative; Candidate/Incident failures remain
inside existing savepoints and cannot erase that evidence. No schema migration.

## Safe hands-on demo

After activating this source version and checking `aegisx status`, use a normal
Linux user, never sudo:

```bash
python3 labs/safe-behaviors/high_priority.py bash --seconds 75
python3 labs/safe-behaviors/high_priority.py python --seconds 75
```

Each fixture opens a real local shell/socket pattern but the listener is fixed to
127.0.0.1 and **sends zero bytes to the shell**. No remote commands, downloads,
credential access, persistence or destructive actions. The bounded process group
and temporary directory are cleaned on completion/Ctrl+C. In another terminal:

```bash
aegisx detections --rule BASH_SOCKET_SHELL_V1 --limit 5
aegisx detections --rule PYTHON_SOCKET_SHELL_V1 --limit 5
aegisx incidents --status OPEN --limit 5
```

Use the fixture's PID/time and the Incident's source Event references to verify
the exact run; `detection_verified=false` is intentional—the fixture cannot verify
the backend by itself. Do not infer failure from only latest-five unfiltered
Events. First activation may need a reconciliation cycle. No automatic historical
replay/rescore. Destructive rules are tested as synthetic metadata only and must
not be demonstrated by running their actual commands.

## Research context, not score authority

- [MITRE ATT&CK Unix Shell T1059.004](https://attack.mitre.org/techniques/T1059/004/)
- [Ingress Tool Transfer T1105](https://attack.mitre.org/techniques/T1105/)
- [Clear Command History T1070.003](https://attack.mitre.org/techniques/T1070/003/)
- [Data Destruction T1485](https://attack.mitre.org/techniques/T1485/)

Thresholds and predicates above are AegisX engineering policy, not ATT&CK scores.
This pack is not ransomware write detection, privilege-exploit proof, general
fileless-malware detection, automatic blocking or comprehensive malware coverage.
