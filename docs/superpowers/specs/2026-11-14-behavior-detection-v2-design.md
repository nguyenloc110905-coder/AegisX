# Behavior Detection v2 — bounded three-hour delivery

User explicitly authorized new rules, score semantics and automatic Incidents;
accepts a temporarily higher false-positive rate. This does not authorize claiming
malware certainty, destructive tests or automatic response. User delegated routine
design choices; these are engineering choices, not prior 6A semantics rewritten.

## Boundary

Use existing process snapshots/argv, existing Event/Detection/Candidate/Incident
tables and savepoints. No new privileged collector, schema migration, infrastructure,
response executor or AI. Keep lifecycle facts truthful: a new
`process.command_line_observed` Event from `process_snapshot` is an observation,
never a fabricated process start. In realtime mode emit it from existing periodic
reconciliation snapshots; in standard polling emit from the existing collection
cycle. No argv re-read by numeric PID or fabricated kernel identity.

## Observation contract

Payload extends ProcessStartedData, plus required boolean `command_line_complete`.
Uses (device, pid, started_at) polling process-incarnation identity, NOT a guessed
kernel start time. Snapshot already reads bounded argv; preserve existing argument
and character limits. Track whether original argv was available/untruncated.
Only complete nonempty argv is eligible for new command rules. Emit changed argv
once per incarnation; bounded 4096-entry tracker, incomplete scans must not infer
exits or clear the cache. Journal before considering an emitted fingerprint saved.
No raw argv in rule reasons/logs; source Event stores existing bounded evidence.
This is snapshot command evidence, may miss short-lived commands and argv is
mutable; it proves what was observed, not that every statement executed.

## Rule pack interface

`detection/rules/command_line.py` exports `command_line_rules()` and a rule-ID to
behavior-dimension mapping `BEHAVIOR_DIMENSIONS`. Stable IDs below, version V1.
Rules evaluate only valid complete `process.command_line_observed`/process_snapshot
events. Source, PID, started_at, argv types/limits, executable and command dispatch
must be validated. Benign help/version/echo/comment forms must not trigger simple
string hits. Shell patterns must apply to actual shell -c scripts, not arbitrary
argv that happens to contain a payload. No family attribution from patterns.

| Rule ID | score/severity | dimension | Predicate intent |
|---|---|---|---|
| BASH_SOCKET_SHELL_V1 | 90/high | network_shell | bash/sh shell command with /dev/tcp redirection and interactive shell/stdin+stdout redirection |
| NETCAT_EXEC_SHELL_V1 | 90/high | network_shell | nc/ncat/netcat with exec option targeting a shell |
| PYTHON_SOCKET_SHELL_V1 | 95/critical | network_shell | Python -c has socket connect + shell spawn + socket stdio/dup2 wiring |
| PERL_SOCKET_SHELL_V1 | 90/high | network_shell | Perl -e Socket/connect + shell + redirected stdio |
| PHP_SOCKET_SHELL_V1 | 90/high | network_shell | PHP -r socket creation + shell process and stdio wiring |
| RUBY_SOCKET_SHELL_V1 | 90/high | network_shell | Ruby -e TCPSocket + shell exec/stdio wiring |
| DOWNLOAD_PIPE_SHELL_V1 | 75/high | staged_execution | curl/wget stage piped to shell inside shell -c |
| DECODE_PIPE_SHELL_V1 | 70/high | encoded_execution | base64 decode pipeline into shell, not decode alone |
| SHELL_HISTORY_DISABLE_V1 | 35/low | defense_evasion | shell -c unset HISTFILE / export HISTFILE=/dev/null / history -c |
| AUDIT_DISABLE_V1 | 85/high | defense_evasion | auditctl -e 0 or --enabled 0, not query/help |
| SETUID_SHELL_V1 | 80/high | privilege_configuration | chmod enabling setuid on a shell executable path |
| RAW_DEVICE_OVERWRITE_V1 | 100/critical | destructive_command | dd zero/random source to raw disk; reject count=0/help |
| RECURSIVE_ROOT_DELETE_V1 | 100/critical | destructive_command | rm recursive+force root with --no-preserve-root; never executed by tests |
| STRATUM_MINER_V1 | 60/medium | resource_abuse | miner executable with explicit stratum pool/user arguments |

Scores are priority/urgency, NOT probability or confirmation of malware.
0=no matched covered behavior; 1–39=context; 40–69=review; 70–89=high priority;
90–100=urgent. 100 reserved for explicit destructive command forms or independent
corroboration of an already strong command pattern. No promise of calibrated
statistical accuracy. 90/high and 95/critical are intentionally rule-specific
observed severity labels; Incident severity uses existing risk thresholds.

## Scoring and promotion

New behavioral risk is max contribution per behavior dimension, then maximum
dimension score. If at least one score>=80 and at least two independent dimensions
are present, add 10 capped100. Repeats, multiple languages and related rule hits
in the same dimension never grow score. Only NEW behavior policy uses this formula;
historical Incident policies retain their historical formula and evidence.

For new detections, create one Candidate per source Event if behavioral risk>=80.
Strategy `STRONG_COMMAND_BEHAVIOR_V1`; candidate key hash device+sourceEvent+strategy;
events=[source Event], detections=new rules on this source Event only; confidence
high means complete explicit command-pattern evidence, NOT certainty of attack.
Registered policy `STRONG_COMMAND_POLICY`, version1, requires the exact supported
strategy, valid complete observation, consistent same-device relationships,
score>=80, high confidence and valid identity. Group by device+pid+started_at+policy;
title describes the command behavior, status OPEN/disposition UNDETERMINED.
Do not automatically mark CONFIRMED_THREAT. Preserve idempotency/frozen Incident
rules; malformed or conflicting evidence creates nothing. Promotion/correlation
failure must not roll back committed valid Event/Detection evidence.

## Delivery evidence

Each rule: positive, nonmatch, malformed/irrelevant, score and evidence reference.
Scoring: repeats, same-dimension overlap, independent dimensions, 0/100 and order.
Incident: positive high pattern, low context no promotion, duplicate replay,
cross-device/incomplete rejection, failure isolation, frozen lifecycle.
Run API/agent tests, Ruff/mypy, dedicated PostgreSQL ingestion/promotion checks.
Two real safe loopback-only shell fixtures; sink NEVER sends commands, no host
credentials/data read, child process-group cleanup and bounded runtime. Actual
collector → journal → HTTP → DB → rule → Incident readback, not fixture-labeled
events or synthetic daily evidence. Destructive rules tested with synthetic
metadata only, clearly labeled; never execute destructive commands on host/VM.
