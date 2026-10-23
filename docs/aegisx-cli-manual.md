# AegisX CLI Manual

This is the operator manual for the current Linux development bundle. It runs AegisX from a source
checkout; it is not yet a standalone signed endpoint package.

## Install once

Required on the machine:

- Linux, Git, and `uv`;
- Python 3.12 (downloaded by `uv` when needed);
- either Docker Engine with Docker Compose, or Podman with `podman-compose`.

From the repository root:

```bash
./scripts/install-aegisx
aegisx doctor
```

The installer places the `aegisx` command in the user environment through `uv tool install`. If the
shell cannot find it, add `$HOME/.local/bin` to `PATH`, restart the shell, then rerun `aegisx doctor`.

## Choose process collection mode

AegisX always supports **Standard polling**. **Enhanced realtime** is optional and observes Linux
process fork/exec/exit closer to kernel time. It does not make network collection realtime and does
not block an attack.

Read-only checks need neither Compose/PostgreSQL nor administrator access:

```bash
aegisx realtime-check
aegisx realtime-status
```

`realtime-check` verifies OS/architecture/kernel BTF, the locally built helper, fixed safe paths,
and required capability tools. It does not grant permission. `realtime-status` verifies the exact
installed helper hash, versioned consent receipt, file owner/mode, approved capability set, and the
effective agent mode (`environment`, `.env`, or default).

To enable interactively:

```bash
aegisx realtime-enable
```

The menu has no default. Choose `1` for Enhanced realtime, `2` to keep Standard polling without
changing the host, or `q` to cancel. Automation must state consent explicitly:

```bash
aegisx realtime-enable --yes
```

Only this confirmed operation invokes `sudo`. It stages one fixed root-owned helper at
`/usr/libexec/aegisx/aegisx-ebpf-helper`, verifies its SHA-256 after the privileged copy, grants
exactly `CAP_BPF,CAP_PERFMON`, runs a bounded harmless attach/load proof, and activates it atomically.
It never grants `CAP_SYS_ADMIN`, modifies sudoers, elevates the Python agent, reads arbitrary files,
captures packets, or changes firewall rules. If verification fails, polling remains active; an
upgrade failure restores the previous helper and receipt.

Disable with explicit confirmation:

```bash
aegisx realtime-disable
# or for automation
aegisx realtime-disable --yes
```

Disable stops only a process executing the exact installed helper inode, removes its capabilities,
binary and receipt, selects mode `off`, and resets only the non-evidence process baseline so the
next complete polling snapshot is baseline-only. It does **not** delete identity, token, SQLite
journal, PostgreSQL, Event, Detection, Candidate, or Incident data. Restart `aegisx run` after an
enable/disable change.

Enhanced mode requires Linux kernel 5.8+, readable `/sys/kernel/btf/vmlinux`, little-endian
`x86_64` or `aarch64`, file-capability support, and a helper built for the machine. This source
bundle can build it when Rust, Clang, `bpftool`, and libbpf development packages are available. An
unsupported host should stay on Standard polling; broad privilege is not a supported workaround.

## Start and use the console

```bash
aegisx run
```

The launcher finds the checkout, validates a Compose provider, starts PostgreSQL, synchronizes the
API and agent environments, applies Alembic migrations, waits for API readiness, and opens the
terminal Operator Console. The first run may take several minutes while images and Python packages
download.

Console keys:

| Key | Action |
|---|---|
| `1` | Overview (default landing page) |
| `2` | Devices |
| `3` | Events |
| `4` | Detections |
| `5` | Candidates |
| `6` | Incidents |
| Enter | Follow the selected Incident, activity group, or Detection to its evidence |
| `c` | Clear the current evidence filter |
| `r` | Refresh the bounded read-only view |
| `p` | Pause/resume automatic Overview refresh (5 seconds) |
| `q` | Quit and clean up launcher-owned processes |

Use `aegisx run --no-ui` for API and agent logs instead of the console. Use `aegisx stop` to stop the
Compose PostgreSQL service. Normal stop does not delete its volume.

Overview and headline counts update automatically every 5 seconds. At most one database read runs
at a time; a slow read is skipped at the next tick and a failed read keeps the last successful view.
The selected Overview item and scroll position are preserved when that item still exists.
Devices/Events/Detections/Candidates/Incidents tables stay on their current snapshot so incoming
data cannot move the evidence you are reading. Press `r` to load newer evidence; the status line
shows the latest stored Event count while the table is held. Automatic refresh preserves
drill-down filters; `r` and `c` explicitly return to an unfiltered snapshot. `p` pauses database
refresh only; collection, delivery, and the local runtime health indicator continue.

The coverage panel reads the local agent's runtime heartbeat, not the installation receipt.
It distinguishes Enhanced realtime healthy/starting/degraded, Standard polling, and polling
fallback. A missing or more-than-15-second-old heartbeat reports unavailable/stale. The reported
loss counter belongs to the current helper session; zero loss does not prove complete historical
coverage. Delivery status describes the last completed delivery attempt, and new Events can still
wait in the journal until the next batch. System and network telemetry continue polling.

For developer-only safe host validation while Enhanced monitoring is running:

```bash
uv run --project apps/api python scripts/validate-realtime-safely.py
```

This takes about 2 minutes, uses temporary fixtures and loopback sockets, and saves a private JSON
report in the agent state directory. It adds ordinary test telemetry. Nonzero exit means a required
capture/coverage check failed; it does not mean actual malware was found. Read the
[historical failed run](validation/2026-10-06-safe-host-validation.md) and the
[reconciliation repair and fresh verification](validation/2026-10-07-reconciliation-repair.md)
before interpreting it as a security benchmark.

Sau khi cập nhật code, thoát phiên AegisX cũ bằng `q`/`Ctrl+C`, rồi chạy lại `aegisx run`.
Không cần bật quyền realtime lại nếu `aegisx realtime-status` vẫn báo receipt hợp lệ. Bản sửa
reconciliation đọc sự kiện trong khi quét tiến trình và đợi đủ một mốc dữ liệu hữu hạn; máy không
cần ngừng tạo sự kiện mới. Thiếu evidence thật vẫn được báo coverage gap. Realtime ở đây chỉ thu
thập lifecycle tiến trình; không có nghĩa AegisX đã phát hiện hoặc chặn mọi mã độc/leo thang quyền.

### Read Overview before investigating

The device card reads `ENROLLED / RECENT / STALE`. `ENROLLED` means collection is enabled for the
stored device record; it does **not** mean the endpoint is online. `RECENT` means its last telemetry
arrived within the configured freshness threshold (90 seconds by default). Every enrolled record
that is older or has never reported is counted as `STALE`.

`Needs attention` lists only `OPEN`/`INVESTIGATING` Incidents that still have at least one linked
CorrelationCandidate, Detection, and Event. They are ordered by severity, risk score, latest
evidence, then UUID. An active workflow does not mean confirmed malware. Active Incident records
with incomplete evidence links are excluded and reported in the warning line instead of being
silently presented as trustworthy security cases. Read confidence and disposition as well as
severity. An empty list is not a guarantee that the endpoint is safe: polling and the current small
rule pack leave coverage gaps.

The Security Signals summary groups deterministic positive-score Detection matches by device,
rule, severity, and score over the trailing 24 hours. Ordinary process lifecycle Events remain raw
evidence and do not create default score-zero Detections, so process churn cannot fill this view.
Its trailing 24-hour interval includes both boundaries, from refresh time minus 24 hours through
refresh time. Match totals and first/last timestamps summarize existing evidence; aggregation does
not delete, merge, or rewrite the stored Events or Detections. Overview counts cover the matching
database rows even when a displayed table is capped.

Select an attention row and press Enter to open that exact Incident's linked Candidates,
Detections, and Events. Select an activity group and press Enter to open Detections for the exact
device UUID, rule ID, severity, and score bucket. Group drill-down includes retained history beyond
the summary's 24 hours but does not mix other severity/score variants. Select a Detection and press
Enter to load its exact immutable source Event, even when that Event is outside the default bounded
Event table. Only the promoted safe Event fields are shown; raw payload and metadata remain hidden.
Evidence lists are bounded to 200 rows per list. Use `3`, `4`, and `5` to inspect the filtered
Incident evidence. Both `r` (refresh) and `c` reload the unfiltered snapshot, so enter the selected
group or Incident again after refreshing. UUIDs, not row positions
or device names, identify the evidence. The view intentionally omits raw payloads, command lines,
metadata, and credentials.

The Overview headings say `showing N of TOTAL`, so a bounded table is not mistaken for the full
database result. The status line is scoped to the active table: after opening Incident evidence,
switching among Events, Detections, and Candidates continues to name that Incident; a later
Detection-group filter changes only the Detection table's scope. Detail reads run in cancellable
background workers, so tabs and `q` remain responsive. A newer selection or refresh supersedes an
older unfinished read and prevents its result from replacing newer data.

A failed refresh retains the last successful tables with a `Data stale` warning. Failed or missing
drill-down keeps the current tables and reports `Evidence no longer available`; those retained rows
must not be interpreted as evidence for the failed selection. First-load failure reports
`Data unavailable`, not an empty/safe verdict.

The default rule reports only listener-opened transitions as low severity (score 5). A benign Python
development listener is not automatically malicious and the current low-confidence process/listener
Candidate has no production Incident-promotion policy. Standard process mode and all network
transitions poll every 30 seconds, so short-lived activity may be missed. Enhanced process mode uses
kernel fork/exec/exit evidence, but explicit coverage gaps are still possible. This console is
read-only and performs no response or blocking.

## Data status and retention

There are now two separate storage layers:

- **endpoint journal**: the agent first writes each generated Event to private local SQLite;
- **server evidence**: the unchanged Event is then delivered to PostgreSQL for Detection,
  CorrelationCandidate, and Incident processing.

Writing locally happens before the network call. If local persistence fails, that Event is not sent
and the cycle reports degraded coverage. This prevents the server from appearing complete while the
endpoint copy is missing.

Inspect the endpoint journal without Docker, Podman, API, or PostgreSQL:

```bash
aegisx local-data-status
aegisx local-verify
aegisx local-prune --dry-run
```

`local-data-status` reports aggregate counts, event types, delivery states, logical payload bytes,
physical SQLite file bytes, and coverage-gap count. Delivery states mean:

- `PENDING`: safely stored locally but not yet acknowledged by the server;
- `ACKED`: the server accepted it or reported the same UUID as a duplicate;
- `QUARANTINED`: the server permanently rejected that individual Event, so automatic retry stopped
  but the local evidence remains.

`local-verify` parses each Event and checks its UUID, canonical size, and SHA-256 checksum. This finds
accidental corruption. It is **not a digital signature**: an attacker able to rewrite the database
can also recompute an unsigned checksum. A future server-anchored/signed checkpoint is required for
strong tamper evidence.

Journal writes now reuse a checked payload-size total instead of scanning the entire
history for every Event. This makes retained history less costly without weakening quota,
checksums or durable-before-ACK. Restart/prune/other-writer changes cause recalculation.
No new command or permission is needed: restart `aegisx run` after updating the checkout.
`local-data-status` and `local-verify` still read real stored data, not this transient cache.

Local policy version 2 keeps acknowledged data for at least 24 hours (`BULK` observations and
high-volume realtime process lifecycle), 7 days (`OPERATIONAL` system status), or 30 days
(`SECURITY` polling/network transitions and coverage gaps). `PENDING`,
`QUARANTINED`, and unknown/future event types are never automatically pruned. Review first, then use:

```bash
aegisx local-prune --apply --yes
```

The 256 MiB default is a logical payload quota, configurable with
`AEGISX_LOCAL_TELEMETRY_MAX_BYTES`. SQLite's physical file can be larger because of indexes, WAL,
and reusable pages. Under pressure AegisX removes only already-eligible acknowledged rows, oldest
low-priority data first. If safe pruning cannot make space, it rejects the whole new batch and records
a bounded coverage gap instead of silently deleting protected evidence.

For backup, stop the agent first and copy the complete agent state directory, or use SQLite's online
backup mechanism. Copying only `outbox.sqlite3` while the agent is writing can omit WAL data.

Server-side status and retention still use PostgreSQL:

Inspect aggregate storage first:

```bash
aegisx data-status
aegisx prune --dry-run
```

These commands are read-only. Output contains aggregate row counts and timestamps, not raw event
payloads, command lines, tokens, or metadata.

Retention policy version 2 uses the API-controlled `ingested_at` time and exact source where needed:

- process resource and network snapshot observations: 24 hours;
- system status: 7 days;
- realtime `process_ebpf` lifecycle: 24 hours unless protected as higher-order evidence;
- polling process/network transitions and coverage gaps: 30 days;
- unknown future event types: never automatically pruned.

Candidate- or Incident-linked Event/Detection evidence is protected. A dry-run is only a snapshot;
concurrent ingestion can change the later apply count.

Destructive command:

```bash
aegisx prune --apply --yes
```

Run it only after reviewing a fresh dry-run and taking any required backup. It deletes eligible
standalone Events and their standalone Detections in transactions of at most 1,000 Events. A failed
transaction rolls back as a unit; previously completed batches stay committed. It does not delete
Candidates, Incidents, agent identity, credentials, outbox, or quarantine. PostgreSQL may retain the
physical file size until normal vacuuming reuses freed pages.

Development-only full reset:

```bash
aegisx dev-reset --yes
```

This is more destructive than prune: it removes the local development PostgreSQL volume and all
server-side evidence. It is refused outside the development environment or without confirmation.
Agent state remains on disk. Do not use it as normal cleanup.

## Where data lives

- PostgreSQL evidence: named Compose volume `aegisx_postgres_data` (the runtime may prefix the
  project name according to the Compose provider).
- Agent state by default: `$HOME/.local/state/aegisx/`.
- Agent identity and credentials: private files in the agent state directory.
- Endpoint Event journal and delivery state: `outbox.sqlite3` in the same directory. Directory mode
  is `0700`; database and fallback coverage-gap file mode is `0600`.
- Process/network comparison baselines and launcher ownership state: the same private directory.
- Realtime consent receipt: `realtime-consent.json` in the same private directory; it contains no
  token and binds consent to the installed helper path and SHA-256.

Set `AEGISX_AGENT_STATE_DIR` to intentionally relocate agent state. Back up both the PostgreSQL
volume/database and the agent state directory for a complete development recovery point. Local
Events are an endpoint journal; PostgreSQL remains the authoritative central source for Detection,
CorrelationCandidate, and Incident records. Selective upload is not implemented: the agent still
sends the same stored Event stream.

## Troubleshooting

### No valid Compose provider

`podman` alone is insufficient. Install `podman-compose`, or install Docker with its Compose plugin.
Then verify:

```bash
podman compose version
aegisx doctor
```

To force a valid provider:

```bash
AEGISX_COMPOSE_COMMAND='podman compose' aegisx doctor
```

On rootless Podman, start its user socket if needed:

```bash
systemctl --user enable --now podman.socket
```

### PostgreSQL port is occupied

Create `.env` from `.env.example`, change both `POSTGRES_HOST_PORT` and the port inside
`DATABASE_URL` to the same free host port, then rerun `aegisx run`.

### PostgreSQL could not be started

Run `aegisx doctor`, then inspect the provider directly:

```bash
podman compose --env-file .env config
podman compose --env-file .env up -d --wait postgres
podman compose --env-file .env logs postgres
```

Use `.env.example` instead of `.env` in those commands when no local `.env` exists.

### Slow or interrupted first run

Rerun `aegisx run`; image and package downloads are cached and resume through their normal tools.
The launcher gives setup commands a bounded 15-minute budget and reports a bounded diagnostic on
failure.

## Current security boundary

### First execution signals

With Enhanced realtime healthy, the default backend also evaluates `EXEC_TEMP_PATH`
(low/10), `EXEC_TEMP_PATH_UID0` (medium/20), and `EXEC_FD_PATH` (low/10).
These mean a reported execution path matched a rule, not that malware or privilege
escalation was proved. In Overview, select a signal group and press Enter for its
Detections, then Enter for the source Event; `c` clears the filter.

For a harmless test, keep `aegisx run` open and run this from the checkout in another terminal:

```bash
uv run --project apps/api python scripts/validate-execution-safely.py
```

No sudo or malware is needed. The script checks normal, temporary-path and FD-path
execution and prints a private report path. See [execution-behavior.md](execution-behavior.md)
for limitations; UID 0 is tested synthetically, never granted by this host test.

Standard process and all network/system telemetry poll and can miss short-lived activity. Enhanced
mode observes process leaders through eBPF but is still monitoring, not realtime prevention, and
reports any known loss/degraded interval as a coverage gap. Missing or ambiguous evidence suppresses
claims instead of inventing them. A Detection is a deterministic rule match, not automatic malware
attribution. AegisX currently performs no automatic response, isolation, notification, AI analysis,
or web/desktop UI.

A Detection only says a deterministic rule matched evidence. It cannot directly block a process or
network connection. Decision/Policy must justify a future action, and a separate future Response
layer must execute it with approval and audit controls.

A future packaged endpoint release must bundle or install its runtime and service lifecycle and
verify signed artifacts. This development bundle still requires the source checkout and `uv`;
server commands additionally require a working Docker/Podman Compose provider, while `local-*`
commands do not.

## Persistence preparation check — development branch only

The snapshot-validation development adapter also requires the ordinary-user agent
environment: run `uv sync --project apps/agent` from the checkout. It checks that
the real decoder and its dependencies load before privileged acquisition. This
does not enable Persistence, install a service, or certify installed acceptance;
there is not yet a public Persistence enable command on this branch.

Updated on `feature/persistence-verifier-installation`, not yet on the installed stable launcher.
From that checkout, use its own launcher explicitly:

```bash
uv run --project tools/launcher aegisx persistence-check
```

This checks both already-built release binaries, `aegisx-persistence-helper` and
`aegisx-persistence-verify`, under `components/persistence-helper/target/release/`,
and their root-controlled runtime dependencies. It requires Linux x86_64, an ordinary
nonroot user, distro `readelf` (binutils), `ldconfig` and a trusted loader cache.
If the artifact is missing, build it as your normal user:

```bash
cargo build --release --manifest-path components/persistence-helper/Cargo.toml
```

The check does not execute that artifact, require sudo, start PostgreSQL, change
services, write consent or collect configuration. Success means **preparation
passed**, not that a privileged sandbox was accepted or Persistence detection is
running. Internal installation/upgrade/disable/rollback transactions now have
isolated tests, including verifier installation and v1-to-v2 receipt upgrades.
There is no user-facing enable/disable command or full installed acceptance
adapter yet. **Do not call the internal installer with a fake
proof callback**, or manually grant file capabilities, setuid or passwordless
sudo to this helper. See [the current installer boundary](persistence-installer.md).
