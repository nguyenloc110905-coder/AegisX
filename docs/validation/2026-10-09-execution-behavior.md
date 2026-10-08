# Execution Behavior Pack validation — 2026-10-09 local time

## Scope

Three independent pure rules on complete `process_ebpf` exec evidence:
`EXEC_TEMP_PATH` low/10, `EXEC_TEMP_PATH_UID0` medium/20 and `EXEC_FD_PATH` low/10.
No source collector, protocol, privileges, Incident 6A, schema, correlation strategy,
promotion policy or response execution was changed. Reported invocation path and real
UID support these context signals, not malware or privilege-escalation conclusions.

## Automated checks

- TDD: matching tests initially failed against the old registry. Long path and extreme
  PID regressions failed before the respective bounded-reason and PID-gate fixes.
- API with real dedicated PostgreSQL: 246 passed. The dedicated test DB is
  `aegisx_realtime_test`, never the live `aegisx` database.
- New unit tests cover path prefixes, UID exclusivity, FD variants, normal programs,
  incomplete/malformed identity, control characters, ambiguous/relative paths,
  irrelevant type/source, score/severity, evidence IDs and oversized reason inputs.
- PostgreSQL ingestion test uses five synthetic Events: normal, nonzero-UID temporary,
  UID-0 temporary, FD and maximum-length temporary path. Four Detections persist with
  exact links; replay accepts zero/duplicates five; no Candidate or Incident is created.
  Unique fixture Device deletion cleans only its own rows.
- The same real repository feeds a headless Textual console: Overview signal group →
  Enter → Detection → Enter → source Event. Unique device selection avoids cross-device
  fixtures. No fake repository is used for this integration proof.
- Agent: 207 passed; isolated launcher: 95 passed. Neither source package was changed.
- API/agent/launcher Ruff format/check and strict mypy passed (58/29/9 source files).
- Safe scripts Ruff format/check passed. Docker and Podman Compose config passed;
  rootless Podman started the PostgreSQL service and its health check passed.
- Alembic upgrade/current/heads confirmed the single `0007_realtime_process_identity`
  head. Existing full integration suite also verifies its downgrade/upgrade round trip.
  No new migration is needed for registered pure rules.
- Patch whitespace checks pass for changed feature paths. Global `git diff --check`
  still reports the two pre-existing user Markdown hard-break trailing spaces in the
  realtime design spec; that unrelated file is deliberately preserved and not staged.

## Harmless real-host proof

Ran as the regular user on the real local Enhanced realtime stack. Only owned child
processes and an owned temporary copy of `/usr/bin/true` were executed. The FD fixture
opens the ordinary `/usr/bin/true` file; it is deliberately not anonymous-memory malware.
No sudo, privilege grant, downloaded payload, exploit, external target or user-document
mutation occurred. UID-0 is synthetic PostgreSQL evidence only.

Early host artifacts:

- `~/.local/state/aegisx/execution-proof-20261008T214414Z.json`
- `~/.local/state/aegisx/execution-proof-20261008T214545Z.json`
- `~/.local/state/aegisx/execution-proof-20261008T214733Z.json`

Each observed 10 lifecycle Events for the three fixtures and exactly two low/10
Detections. Normal `/usr/bin/true` produced none. Journal checksum/ACK, source Event
links and console repository reads passed, with no linked Candidate or Incident.
The harness was subsequently strengthened to require exactly one start/exit and one
complete kernel identity per fixture, expected invocation paths for Detection sources,
and healthy sampled runtime throughout. Final-code acceptance is recorded below.

## Operational limit observed, not hidden

During the first concurrent full-suite/tooling load, realtime reconciliation logged a
timeout: required produced watermark 2279, consumed 2100. It entered degraded/fallback,
recorded `telemetry.coverage_gap` at `2026-10-08T21:44:57.717341Z`, and recovered.
The first host artifact finished before that later gap, so its three successful captures
must not be described as a loss-free full-load endurance result. Fixture capture passed;
unbounded/high-load realtime coverage is not proven and remains a separate hardening task.
The approved detection pack does not modify reconciliation architecture to conceal this.

The first automated suite run also failed a console fixture count because an earlier
registration-response mistake in the new test left one empty test Device. The test was
fixed to use the real nested registration response; that exact empty Device was removed
from the dedicated test database. Reruns passed; live telemetry was never reset/pruned.

## Final-code acceptance

Final report: `~/.local/state/aegisx/execution-proof-20261008T215041Z.json`
(2026-10-09 04:50–04:51 local time). Final-code host run passed all three fixtures:
10 lifecycle Events; two low/10 matches; zero normal-program matches; single complete
identity, exact start/exit counts and expected invocation-path evidence; journal checksums
and ACKs; console reads; no linked Candidate/Incident. Runtime samples remained healthy,
reported lost=0, and no new coverage-gap Event was found in this run. The final API
suite running concurrently passed 246/246, with no integration skips, and Ruff/mypy
passed again. These bounded passes do not negate the earlier high-load timeout.

Independent read-only review found no unresolved issues after fixes for extreme PID
reason length, PID-reuse-safe fixture checks, expected exec sources and cross-device
console selection.

## Remaining limits

Lexical path signals cannot inspect argv, interpreted scripts, inode signatures,
credential transitions, persistence, file encryption or malware families. Unknown,
relative, aliased, empty or truncated exec paths and missing capture coverage can evade
them. Separate execs may create repeated low signals, grouped by existing console reads.
Authenticated Event source labels are not kernel attestation. Batch delivery and stable
detail snapshots mean realtime process capture is not instant UI delivery. No blocking,
AI, response, or new UI was implemented. No general malware detection rate is claimed.
