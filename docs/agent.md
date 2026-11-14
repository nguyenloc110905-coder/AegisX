# Endpoint Agent

## Command evidence extension (2026-11-14)

Existing snapshots now produce bounded new/changed `process.command_line_observed`
Events from `process_snapshot`, including first baseline observations. Only complete
argv (64args/4096chars) is used by the14 new command rules. Fingerprints persist in
a4096-entry hash-only cache, acknowledged after journal enqueue; a cache-write
failure allows re-observation without losing journal evidence. Newest process
incarnations are selected first under the existing cap. No extra snapshot scan,
privilege or eBPF program. Standard run/collect-once and enhanced reconciliation
use the same observation builder. Command matching can miss processes shorter
than snapshot cadence, even when kernel lifecycle capture observes their exec.
Exact source/type is BULK24h under local retention policy4. See
[Behavior Detection v2](behavior-detection-v2.md).

Status: realtime process telemetry foundation implemented and verified on supported Linux.

## Optional credential component (feature branch, default OFF)

`AEGISX_CREDENTIAL_TELEMETRY=false` remains the default. Enabling it additionally
requires `credentials-consent.json` with feature `credential_changes`, version1,
aware consent time, exact installed helper path/hash. Lifecycle consent does not
authorize the new component. The agent checks a regular root-owned nonwritable
helper, safe root-owned parent chain, exact file capabilities CAP_BPF,CAP_PERFMON
and receipt hash before passing the sole credential opt-in environment variable.
Python stays unprivileged; no root/CAP_SYS_ADMIN fallback exists.

Canonical credential Events are committed to the existing FULL/WAL SQLite journal
before ACK. A failed write retains one bounded pending Event in memory and retries
it before starting another helper session; no HEALTH ACK skips it. This slot is
not crash-durable when storage itself is unavailable. Already committed evidence
survives journal reopen/replay, offline delivery and quarantine behavior. Credential
failure/status is independent of lifecycle; no polling reconstruction is invented.
An unexpected credential session loss keeps its gap open across fallback/backoff
and repeated helper-start failures. Only active credential HEALTH closes it as
realtime recovery; deliberate coordinator/service shutdown finalizes unavailable.

Runtime heartbeat schema2 adds strict credential state/reason/counters. Readers
accept schema1 as credential-unknown, not active. Missing/stale/malformed heartbeat
cannot prove health; failure to write this advisory file must not lose evidence.

Installation adds a bounded ordinary-user native proof using one owned private
user-namespace child, not host-root acquisition. Hosts denying user namespaces fail
the proof conservatively, even if other credential capture could work. Actual
root-gain/drop/regain fixtures run only in the explicitly authorized disposable VM.
Install/config/both-receipt rollback is tested, but automatic recovery after power
loss mid-install and interactive sudo/PAM compatibility are not claimed verified.

## Two collection modes

Standard polling is the safe default. Every complete process snapshot is compared with the prior
private `(PID, create_time)` baseline. It emits `process.started` or `process.exited` only for proved
changes; an incomplete lookup retains the old baseline and cannot manufacture an exit. Network
listener/connection transitions still use the same consecutive-complete-snapshot rule. Optional
high-volume resource and network observations remain disabled by default.

Enhanced realtime is explicit-consent Linux process lifecycle capture. A small root-owned Rust
helper attaches CO-RE eBPF programs to `sched_process_fork`, `sched_process_exec`, and
`sched_process_exit`. Canonical identity is exactly
`(boot_id, tgid, process_start_boottime_ns)`, so PID reuse and reboot cannot merge incarnations.
The helper receives only `CAP_BPF,CAP_PERFMON` for load/attach and immediately drops effective
capabilities afterward. The Python agent, API, PostgreSQL, and console remain unprivileged.

The helper uses one inherited Unix `SOCK_SEQPACKET` socket and a bounded version-1 protocol. The
agent validates strict sequence/session/boot identity and writes each lifecycle Event to SQLite
before returning a cumulative ACK. A slow network therefore cannot pause kernel capture. The
helper reports produced/consumed/lost counters; ring loss, malformed frames, disconnect, permission
failure, unsupported kernels, clock discontinuity, reconciliation mismatch, and local-write failure
become durable coverage gaps instead of silent success.

In `auto` mode a helper failure enters polling fallback: the first complete snapshot is baseline
only, a later complete snapshot may prove transitions, and helper restart uses bounded exponential
backoff. `required` mode fails closed instead. `collect-once` deliberately stays polling-only.
System and network collection are still polling in both modes.

### Reconciliation ordering and identity

Periodic snapshots run concurrently with lifecycle ingestion; a slow `/proc` scan must not pause
durable writes or helper ACKs. The coordinator records the snapshot's completion in `CLOCK_BOOTTIME`.
Once a previous HEALTH timestamp is at/after completion, the next HEALTH's produced counter is
frozen as a finite watermark. Comparison waits until a HEALTH reports consumed >= that watermark.
Earlier lifecycle packets on the ordered socket have then been journaled before ACK. Newer records
may keep arriving: the system does not require produced == consumed or a globally idle machine.

Only one reconciliation snapshot is pending. Scan plus fence starts with a deadline of four
configured heartbeat intervals (20 seconds at the default 5-second heartbeat). After freezing the
watermark, each successfully journaled lifecycle record within that finite prefix renews the
unexpired deadline by the same interval. Newer records, credentials, control packets and failed
writes cannot extend it; a late commit preserves evidence but cannot revive an expired deadline.
The durable lifecycle counter resets per helper session. A drained HEALTH is still required:
progress alone never proves reconciliation complete. Failure opens a coverage gap
with bounded progress logging and follows existing auto/required fallback rules; already committed
Events survive. Incomplete snapshots do not change the baseline or manufacture transitions.
This is a progress deadline checked by the receive loop, not cancellation of an indefinitely blocked
SQLite write or ACK. [Native backpressure regression](validation/2026-11-04-reconciliation-progress-deadline.md).

Pending FORK/EXIT evidence retains full kernel start identity until comparison. To match Linux
psutil observations, the snapshot carries internal `polling_boot_time` and `SC_CLK_TCK`: polling
start ticks are `round((create_time - polling_boot_time) * CLK_TCK)`, compared with
`floor(process_start_boottime_ns * CLK_TCK / 1e9)`. Exactly one matching start is required; PID alone,
missing boot-clock metadata, or multiple matching incarnations is insufficient. An EXIT received
during a scan cannot erase evidence for a process sampled earlier or still visible as a zombie.
Ended pending incarnations are pruned after a complete comparison; state resets per helper session.

This is a tick-precision polling cross-check, not a replacement for canonical nanosecond identity.
Same-PID reuse within one `/proc` clock tick can be indistinguishable from an unchanged polling
baseline; when multiple retained starts expose that ambiguity the check fails closed. Kernel Event
identity remains exact. Wall-clock changes during a scan may invalidate the bridge and cause a gap
rather than an invented transition. No new Event type, database schema, or security policy is added.

The running agent publishes a private, atomic `agent-runtime.json` heartbeat every 2 seconds in
its state directory. It includes only process PID, publication timestamp, coordinator state,
current-session reported loss, and last delivery outcome. It is advisory operational state, not
Event evidence; write failure cannot stop capture/delivery. Graceful shutdown marks it stopped.
The local console validates the contract, process liveness, and a 15-second freshness limit before
displaying it. Installation or configured `auto` alone never proves healthy realtime capture.

## Local-first delivery

Every normalized Event is committed before network delivery to the private schema-v3 SQLite
journal at `$AEGISX_AGENT_STATE_DIR/outbox.sqlite3` (default
`$HOME/.local/state/aegisx/`). Rows preserve global sequence, canonical payload, SHA-256 checksum,
priority, and `PENDING`/`ACKED`/`QUARANTINED` state. Server acceptance or duplicate acknowledgement
changes the local row to `ACKED` without deleting it. Transport failure leaves it `PENDING`.

`AsyncLocalTelemetryStore` serializes one SQLite connection and moves blocking work off the asyncio
loop. Storage pressure prunes only expired acknowledged rows permitted by versioned retention. It
never evicts pending, quarantined, unknown, or protected evidence merely to accept a new batch. A
private atomic sidecar is the bounded fallback if SQLite cannot record its own gap.

Payload quota accounting uses a connection-local exact usage cache rather than scanning
all retained rows per lifecycle Event. The cache is checked inside `BEGIN IMMEDIATE`
against SQLite `data_version` (external commits) and `total_changes` (own mutations,
including rollback). It is recomputed after invalidation/restart and updated only after
successful commit, tagged with the version observed before releasing the write lock.
Successful ACK/quarantine metadata-only commits preserve a cache that was already valid under
the write lock; external writes and failed/rolled-back mutations still invalidate conservatively.
Automatic space reclamation reads eligible rows incrementally and stops once enough bytes are
found, retaining priority/oldest order and incoming duplicate protection. It no longer loads the
entire eligible history to admit one Event. Quota, retention and durable-before-ACK are unchanged.
SQLite rows remain authoritative; this is not a persistent counter or an integrity proof.
Automatic quota pruning excludes incoming batch IDs so retrying expired ACKED evidence
cannot delete/reinsert it, reset its delivery state, or undercount the admitted payload.
Explicit retention pruning, schema-v3, checksums, `synchronous=FULL`, one-Event durable
commit before helper ACK remain unchanged by quota accounting. Reconciliation progress deadlines
are documented above.

## Consent and configuration

Use the launcher commands instead of manually changing file capabilities:

```bash
aegisx realtime-check
aegisx realtime-status
aegisx realtime-enable       # explicit menu, no default choice
aegisx realtime-enable --yes # explicit non-interactive consent
aegisx realtime-disable
```

Enable validates the local artifact and platform unprivileged, stages a root-owned fixed-path copy,
checks its hash across the privilege boundary, grants exactly the two capabilities, runs a bounded
attach proof, then atomically activates it and writes a versioned non-secret receipt. A failed
upgrade restores the old binary and receipt. Disable stops only processes executing that exact
helper inode, removes its capabilities/binary/receipt, sets mode `off`, and removes only the
non-evidence process baseline so the next polling snapshot is baseline-only. Credentials, journal,
PostgreSQL, Events, Detections, Candidates, and Incidents are preserved.

Relevant settings are `AEGISX_REALTIME_MODE=off|auto|required`, the absolute helper path, a power-of-
two 1–64 MiB ring size, heartbeat/start timeouts, and bounded restart maximum. Default mode remains
`off` until the consent command selects `auto`. Unsafe paths, ownership, modes, hashes, capability
sets, and platforms fail closed; `CAP_SYS_ADMIN` is never an automatic fallback.

## Limits

AegisX is observation, not prevention. eBPF process capture can still have explicit coverage gaps;
network and system state still poll; arbitrary file contents, packets, DNS, Wi-Fi, and authentication
logs are not captured. The checksum is not a signature. Selective sync, local Detection, automatic
Response, a signed package, and systemd lifecycle remain future work.

## Independent exec-context opt-in (feature foundation)

`AEGISX_EXEC_PROVENANCE=false` is independent of lifecycle and credential consent.
The guard validates an exact-helper-hash-bound root-owned receipt at
`/var/lib/aegisx/consent/<uid>/exec-provenance-consent.json`, protected ancestors,
safe executable mode and exactly CAP_BPF,CAP_PERFMON. Configuration alone and
old receipts cannot authorize this feature. Python remains unprivileged.

Provenance off selects unchanged AGXR1, or AGXR2 with credentials. Explicitly
requested provenance selects AGXR3 even if native enrichment is unavailable.
The helper selects one lifecycle object before attach; it must not attach both
or downgrade a session. EXEC carries metadata; FORK/EXIT do not. Per-exec read
failure remains unknown on valid lifecycle evidence; fallback is explicitly
unavailable. HEALTH attempted/available/unknown count consumed enriched execs,
not all kernel executions or backend deliveries. Existing lifecycle loss remains
separate. Runtime schema3 reports independent provenance/credential states.

Normalization retains deterministic UUID inputs. Exact JSON is committed locally
before ACK and survives offline reopen/retry. Changed payload under an existing
local UUID is an integrity error, never an enrichment. Backend duplicate handling
separately retains its first Event and does not rescore changed evidence.

The new consent installer proves one harmless ELF using a pre-exec held FD and
filesystem-aware oracle; ext4/Btrfs were tested separately. It does not prove
malware detection or backend compatibility. Consent commands require the worker
stopped/exclusive lock and explicit confirmation; start remains a separate user
action after success. See the CLI manual and
[exact installer acceptance limits](validation/2026-10-31-provenance-consent-installer.md).
