# Installed background/realtime acceptance — 2026-10-23

Code under test: main926511c, installed editable launcher from the main checkout.
No application source, privileges, policies, detection semantics or database schema
were changed in this verification. The ordinary-user service was already active.

## Safety boundary

Existing reviewed scripts created only owned child processes, temporary fixture
files and loopback listeners. No malware download, exploit, real privilege grant,
firewall mutation, external target, user-document modification or reboot occurred.
The setuid probe merely asked the OS to switch an unprivileged child to UID0 and
required PermissionError; it did not exploit a vulnerability. Native helper proof
used its own helper instances, including forced kill, not the monitoring helper.

## Real host results

`uv run --project apps/api python scripts/validate-realtime-safely.py` ran
12:17:42–12:19:27UTC. All11 capture groups passed, totaling127 process Events:

| Case | Result | What it proves / does not prove |
| --- | --- | --- |
| Ordinary short process | 3 lifecycle Events | Start/exec/exit capture, not maliciousness. |
| Burst32 | 96 Events | Every bounded fixture incarnation captured. |
| Shell exec chain | 4 Events | One start/exit and both exec observations. |
| Base64-decoded Python `pass` | 3 Events | Process capture only; no encoded-script assessment. |
| Temporary copy of `/usr/bin/true` | 3 Events, low/10 EXEC_TEMP_PATH | Path context, not malware attribution. |
| OS-denied setuid0 | 3 Events | OS denial; AegisX does not observe the attempted syscall. |
| Create/rename16 owned temporary files | 3 Events | Process capture; not file/ransomware detection. |
| Python with8 threads | 3 process Events, zero thread Events | Leader filtering; threads not mislabeled as processes. |
| SIGTERM to owned child | 3 Events | Exit evidence for the fixture only. |
| Benign listener75seconds | 3 process Events, one opened and one closed | One low/5 LISTENER_OPENED and a low-confidence score5 Candidate. |
| Listener0.1seconds | 3 process Events, zero network Events | Existing network polling blind spot, not network coverage success. |

Every fixture incarnation had exactly one start/exit, required exec observations
and one complete kernel identity. Process evidence matched the local journal,
SHA256 and ACK state. No new coverage-gap Event appeared during the test window;
sampled runtime remained Enhanced realtime healthy, reported lost0. This is a
bounded observation, not proof of unlimited/lossless capture. There were no
high/critical matches. Additional read-only audit covered129 unique fixture Events
(127process+2listener) and confirmed zero linked Incidents. Benign evidence was not
deleted or suppressed merely because these are test fixtures.

`uv run --project apps/api python scripts/validate-execution-safely.py` passed
normal/temp/FD cases:10 lifecycle Events, exactly two low/10 Detections with exact
source links, no normal-program Detection and no linked Candidate/Incident. Local
checksums/ACK and existing operator repository reads passed. FD execution used the
ordinary `/usr/bin/true` through `/proc/self/fd`, not a malicious memory payload.

`scripts/test-realtime-helper.sh /usr/libexec/aegisx/aegisx-ebpf-helper` passed:
128process load, reported ring loss0, helper CPU0.020seconds, RSS5352KiB, canonical
protocol, leader identity, effective capability drop after attach, graceful shutdown
and forced-kill socket cleanup. The real service stayed active throughout.

`uv run --project apps/agent python scripts/reproduce-realtime-reconciliation-race.py`
passed: queued FORK was durable before reconciliation; no false coverage gap.

## Delivery latency, not an SLA

Read-only audit of the129 fixture Events compared Event timestamps, local
`recorded_at` and backend `ingested_at` using this host's current clock projection:

| Timestamp to persistence | Median seconds | Minimum | Maximum |
| --- | --- | --- | --- |
| Local journal | 0.284672 | 0.000451 | 0.516898 |
| PostgreSQL/backend | 6.932128 | 2.988439 | 28.948767 |

These are not raw kernel callback latency or service guarantees. Kernel-driven
capture does not imply immediate backend visibility; delivery remains batched.
Any future blocking design must address this boundary explicitly rather than
claiming the current backend pipeline provides immediate prevention.

## Real owned-service restart

An ordinary installed `aegisx restart` at12:21:21UTC recovered a new agent process,
healthy Enhanced realtime and successful delivery by12:21:31UTC (about9.42seconds).
Private identity/credentials bytes were compared without printing hashes/tokens:
unchanged. Journal count84290→84420; no journal reset. Configured enabled/linger
were retained. Intentional stopped/startup time is not claimed as continuous capture.
Reboot/logout and encrypted-home availability were not tested.

## Automated verification and setup correction

- API247passed, all PostgreSQL integrations enabled; agent218passed; launcher156passed.
- Isolated PostgreSQL17 tmpfs container `aegisx-acceptance-20261023-1218`, loopback55443,
  DB `aegisx_acceptance_test`. Live DB was never used for destructive integration tests.
- First API run had17failures/230passes because this fresh test DB was not migrated
  before tests requiring an existing schema. Later fixtures created schema. The
  required explicit Alembic upgrade was run, then all247passed. No application code
  was changed to bypass this setup error.
- Ruff format/check passed for API, agent, launcher; validation scripts passed using
  explicit `--config apps/api/pyproject.toml` (line length100). A first root-default
  script formatting check used88 and failed; no cosmetic source rewrite was made.
- Strict mypy passed with each package's configuration:59/29/12source files.
- Foundation and Docker/Podman Compose config passed. Alembic current/heads both0007.
  Known main constraint-name drift remains; no clean `alembic check` claim is made.
- Full journal verification after host scenarios:82169/82169valid; after restart:
  85065/85065valid. Counts differ because normal collection remained enabled.

## Private reproducible artifacts

All created mode0600 under `~/.local/state/aegisx/`:

- `safe-validation-20261023T121742Z.json`
- `execution-proof-20261023T121741Z.json`
- `restart-proof-20261023T122121Z.json`

## Remaining limitations

No general malware benchmark, privilege-escalation detection, encoded-script analysis,
file-behavior assessment or attack blocking was demonstrated. Network remains polling;
0.1second listeners can be invisible. Policy/Decision and response execution are not
implemented. These tests establish current evidence/lifecycle behavior, not readiness
to automatically kill or isolate legitimate processes.
