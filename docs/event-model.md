# Event Model

Status: schema version 1 supports truthful polling transitions and realtime Linux process evidence.

Every normalized Event contains `id`, `schema_version`, `timestamp`, `event_type`, `source`,
`severity_hint`, typed `data`, and bounded `metadata`; authenticated device identity supplies
`device_id`. Before delivery the endpoint stores the exact canonical Event in its private SQLite
journal. Server `ingested_at` and endpoint `recorded_at` independently drive their retention rules.

## Process evidence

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
