# Event Model

Status: schema version 1 supports truthful polling transitions and realtime Linux process evidence.

## Optional task credential evidence (experimental feature branch)

`process.credentials_changed`, source `process_ebpf_credentials`, is a matched
`commit_creds` entry/return with complete scalar reads and changed tracked fields.
It describes the actual task/TID, including nonleaders, not every thread in the
process. Identity contains device, boot ID, TGID/leader start and TID/task start;
entry/return boottime ordering is validated. `subject_scope=task`,
`observed_fields_version=1`, `capture_method=commit_creds_fexit` are mandatory.

Before/after each contain raw kernel `ruid/euid/suid/fsuid/rgid/egid/sgid/fsgid`,
user-namespace inode and level. Level0 is the initial namespace on the validated
kernel; raw IDs are not container display IDs/account names. No kernel pointers,
authorization verdict, command line or invented executable are added. Failed
reads, missing/reentered pairs, no-op and denied gain cannot manufacture a change.
Capability-only, supplementary-group/LSM changes, temporary override credentials
and direct memory corruption bypassing the hook are outside this collector.

UUIDv5 uses device/type/boot, both task identities, entry/return times and ordered
before/after scalars; helper session, transport sequence and UTC anchor are excluded.
Protocol2 is opt-in; lifecycle-only protocol1 bytes/semantics remain unchanged.
Both components share ordered ACKs, but keep independent counters/watermarks.
Credentials never alter lifecycle membership or its reconciliation fence.

`realtime_credentials` gaps use `CREDENTIAL_UNSUPPORTED`,
`CREDENTIAL_PERMISSION_DENIED`, `CREDENTIAL_START_FAILURE`,
`CREDENTIAL_CAPTURE_FAILURE`, `CREDENTIAL_RECORD_LOSS`. Capture failure has unknown
loss count; native ring loss has measured counters. Polling cannot recover these
transitions and is rejected as their recovery mode. A credential failure alone
does not claim lifecycle failure. Transport/session corruption is source-fatal.

Only complete nonzero→0 EUID changes within the same initial user namespace match
`EFFECTIVE_UID_ZERO_TRANSITION`, low/10. Legitimate privileged tools also match:
authorization is unknown, not proof of exploitation. No automatic correlation,
Incident or blocking policy was introduced. Source identity is not attestation
against a compromised endpoint. Exact source/type retention is SECURITY30days
under policy3; existing evidence-protection/ACK gates remain intact.

Every normalized Event contains `id`, `schema_version`, `timestamp`, `event_type`, `source`,
`severity_hint`, typed `data`, and bounded `metadata`; authenticated device identity supplies
`device_id`. Before delivery the endpoint stores the exact canonical Event in its private SQLite
journal. Server `ingested_at` and endpoint `recorded_at` independently drive their retention rules.

## Process evidence

`process.command_line_observed`, source `process_snapshot`, is a new/changed
bounded argv observation from an existing process snapshot, including the first
snapshot. It is not `process.started` or an eBPF exec claim. Identity is the
polling `(device, pid, started_at)` incarnation. `command_line_complete` is required
and true only when no argument/character truncation occurred. Rules require true;
maximum64 arguments/4096characters. A bounded hash cache is acknowledged after
journal persistence and survives restart. Incomplete enumeration does not invent
exits. Exact source/type retention is BULK24hours under policy4; linked
Candidate/Incident evidence keeps the existing protection rules. Original argv is
sensitive evidence, not printed in normal match reasons. See
[Behavior Detection v2](behavior-detection-v2.md).

Polling source `process_collector` uses `(PID, create_time)` and complete consecutive snapshots:

- `process.started`: an incarnation absent from the prior complete baseline is now present;
- `process.exited`: a prior incarnation is absent from the next complete snapshot;
- `process.resource_usage`: opt-in snapshot CPU/RSS, not a lifecycle transition.

The first snapshot is baseline-only. Failed/incomplete enumeration does not advance the baseline.
The Event timestamp is observation time, not a claimed kernel transition time.

Realtime source `process_ebpf` uses canonical kernel identity
`(boot_id, tgid, process_start_time_ns)` and kernel boottime:

- `process.started`: process-leader fork evidence;
- `process.exec_observed`: an exec observed for that same incarnation, with bounded executable;
- `process.exited`: process-leader exit evidence, including exit code/signal when available.

Realtime Events additionally carry `boot_id`, `process_start_time_ns`, and
`kernel_event_time_ns`, promoted into nullable PostgreSQL columns. Their UUIDv5 is deterministic
from external device identity, canonical process identity, event kind, and kernel event time;
helper retries/restarts therefore cannot create a second Event for the same kernel record. Legacy
polling rows remain valid with these columns null.

## Network and system evidence

- `system.status`: hostname, OS, kernel, uptime, CPU count, and total memory.
- `network.listener_observed` / `network.connection_observed`: opt-in snapshot presence only.
- `network.listener_opened` / `closed`: canonical protocol/local endpoint changed presence across
  two complete snapshots.
- `network.connection_opened` / `closed`: canonical protocol/local/remote tuple changed presence
  across two complete snapshots.

PID and socket state are attributes rather than socket identity. Missing, malformed, duplicate, or
denied socket data suppresses a transition instead of inventing one. Network timestamps remain
polling observation times; network eBPF and packet capture are not implemented.

## Coverage evidence

`telemetry.coverage_gap` reports a closed interval where collection could not prove completeness.
It carries a bounded category, start/end, optional dropped count, recovery mode, and neutral reason.
Categories include ring loss, helper disconnect/protocol/start/permission/unsupported failures,
clock discontinuity, reconciliation mismatch, and local storage failures. A gap is not an attack
Event and produces no default Detection.

## Detection and correlation

Duplicate Event UUIDs are returned as duplicates and are never evaluated again. The default rule
registry currently creates only low-score `LISTENER_OPENED` Detections from proved
`network.listener_opened`; ordinary process lifecycle and coverage evidence remain raw Events, not
alerts. `ProcessStartedRule` remains independently testable but is deliberately not registered to
avoid filling operator views with score-zero rows.

`PROCESS_LISTENER_ACTIVITY` can correlate one listener Detection with a recent raw
`process.started` Event. Realtime identities use the promoted boot ID/start-boottime tuple; polling
identities retain the legacy aware `started_at` form. The Candidate remains low confidence because
the polling listener Event does not itself prove process create time or maliciousness.

## Optional exec-file kernel context

Existing `process.exec_observed` / `process_ebpf` Events can carry optional
`data.exec_file_provenance`; Event schema and UUID inputs remain unchanged.
Metadata2 names `identity_scope=kernel_inode_superblock`, capture method
`sched_process_exec_bprm_file` and `scope=final_bprm_file`. Available requires
all bounded numeric scalars: dev_major/minor, inode, POSIX file_type tag,
link_count and filesystem_magic. Inode/magic are unsigned64 JSON integers, not
signed database columns, probabilities or trusted file identities.

Unknown (`read_failure`/`missing_file`) and unavailable (`feature_unavailable`)
omit every scalar, including null placeholders. Legacy/off Events omit the
object. Legacy metadata1 remains readable without inferred identity scope/magic;
it is not upgraded on replay or operator read. A shebang can identify the final
interpreter rather than original script. Kernel superblock device is not always
userspace fstat device, notably on Btrfs.

`show event ID --json` exposes only validated bounded metadata, with an explicit
scope note outside the evidence object. Legacy1 is labeled identity unspecified.
Invalid historical objects, wrong source/type and absent metadata are omitted,
not repaired into fake collector observations. No arbitrary Event.data, argv,
environment, file contents or extra resolved paths are exposed. Detail queries
validate original JSON containers rather than SQL-extracted numeric scalars,
avoiding SQLite boolean/integer coercion. No new grouping/rules/scoring follows
from this display foundation.
