# Operator Triage and Signal Summarization Design

## Status and goal

Status: approved in chat for specification review. This document defines design only.

The terminal console must answer the operator's first question: **what needs attention now?**
It must not ask a person to read the complete Event or Detection history. Event, Detection,
CorrelationCandidate, and Incident retain their existing evidence-first semantics; this change adds a
bounded read model and presentation hierarchy without changing persistence or security conclusions.

The default operator flow is:

```text
active Incident -> related Candidate -> supporting Detection -> source Event
```

The console remains read-only. It creates no Incident, policy decision, response action, or threat
attribution.

## Problem statement

The current dashboard gives lifetime totals equal visual weight with current operational work and
lists the most recent rows without aggregation. A large Event or Detection count is therefore easy
to misread as a large attack count. In particular, `PROCESS_STARTED` is informational with score
zero, while `LISTENER_OPENED` is low severity with score five. They are evidence-bearing rule
matches, not automatic alerts.

Raw evidence volume and operator attention are separate problems:

- retention and the local journal bound stored evidence;
- this design bounds and prioritizes what a human sees;
- Detection Engine semantics are not weakened to make the screen quieter.

## Operator information hierarchy

`aegisx run` opens on a new `Overview` tab. Existing domain-specific tabs remain available for
drill-down.

### Needs attention

The primary table contains only Incidents whose status is `OPEN` or `INVESTIGATING`. It sorts
deterministically by:

1. severity rank: `critical`, `high`, `medium`, `low`;
2. risk score descending;
3. most recent evidence timestamp descending;
4. Incident ID as a stable final tie-breaker.

The table labels Incident status, disposition, device, reason/title, risk, confidence, and last
evidence time. It does not reinterpret these fields or calculate a new triage score.

An empty table says `No active incidents detected; monitoring remains active.` It must not say that
the device is safe, clean, or attack-free. Collection coverage and rule coverage remain limited.

### Activity summary

The secondary table summarizes Detection activity over the inclusive trailing 24-hour window. The
database groups rows by `(device_id, rule_id, severity, score_contribution)` and returns:

- match count;
- first match timestamp;
- last match timestamp;
- deterministic severity and score labels.

This turns many identical informational matches into one summary row. It does not merge or delete
the underlying Detection or Event records. Groups sort by severity rank, score descending, last
match descending, device ID, then rule ID.

`PROCESS_STARTED` remains visible in the summary as informational context but never enters `Needs
attention` merely because its count is high. `LISTENER_OPENED` remains a low-severity transition and
does not become an Incident or attack verdict through presentation logic.

CorrelationCandidates remain a separate evidence-relationship layer. They may be summarized by
strategy and confidence, but do not enter `Needs attention` unless an accepted promotion policy has
already created an active Incident. The console must not invent a promotion policy.

### Health and scope

Overview displays:

- active and recently reporting Device counts;
- active Incident count;
- the 24-hour Detection-group count and match total;
- telemetry recency/coverage warning;
- the timestamp of the successfully loaded snapshot.

Lifetime Event and Detection totals move out of the primary attention cards. They remain available
in the existing evidence/data views and maintenance commands, clearly labeled as stored historical
totals.

## Drill-down

Selecting an Incident exposes its persisted Candidate, Detection, and Event references in that
order. Selecting an activity group filters the Detection view to the same device and rule and loads
at most 200 newest rows. A selected Detection can identify its source Event without exposing the
complete raw payload in the overview.

All drill-down queries are server-side filtered and bounded. The console must not fetch the full
history into memory and aggregate it locally. Existing truncation and redaction guarantees remain:
no bearer token, token digest, environment secret, unrestricted command line, or raw payload is
rendered.

Every displayed object retains its immutable database ID. Incident and Detection-group drill-down
must resolve evidence from those IDs rather than display text; a Detection drill-down identifies its
source Event even when the bounded overview intentionally omits raw payload fields.

## Component boundaries

`aegisx_api.console.repository` owns SQL selection, aggregation, time-window filtering, deterministic
ordering, hard limits, and mapping database rows into immutable console records. It does not own
security policy or presentation state.

`aegisx_api.console.types` defines an `OverviewSnapshot` and focused rows for active Incidents,
Detection groups, health, and snapshot metadata. These are read models, not ORM persistence models.

`aegisx_api.console.app` owns the Overview layout, table selection, navigation, keyboard bindings,
empty/error/stale states, and visual styling. It does not perform SQL or security evaluation.

Detection, correlation, Incident promotion, retention, and local-journal modules do not change.
No Alembic migration is required.

## Refresh and failure behavior

Manual refresh remains supported. Automatic refresh or event streaming is a separate collection and
transport decision; this work must not label periodic polling as real-time protection.

On refresh failure, the console retains the last successfully loaded snapshot and marks it stale
with its timestamp. If no successful snapshot exists, it shows `Data unavailable` rather than zero
counts. Operator-facing errors are bounded and direct the user to `aegisx doctor` or service logs;
credentials, raw telemetry, and payload-bearing exception messages are not displayed.

## Existing data

The console presents persisted records truthfully but does not certify that old development data
came from a current production policy. Before operational acceptance, existing Incident rows must be
inspected by policy ID/version and evidence relationships. Test or demonstration rows should be
removed only through an explicit development-data operation; this feature must not silently delete
them.

No historical Detection is rewritten, rescored, or reclassified. The 24-hour summary is a view over
the current stored evidence.

## Safe real-machine acceptance checks

Acceptance on the owner's machine uses only controlled, reversible activity targeting loopback or
temporary local resources:

1. establish a clean process/network baseline;
2. run a short-lived unprivileged process and verify truthful start/exit evidence when consecutive
   complete snapshots prove the transitions;
3. start an unprivileged temporary Python listener on `127.0.0.1` using an available high port, then
   stop it and verify listener-opened/closed evidence when observed across complete snapshots;
4. verify a legitimate Python development listener remains low severity and does not automatically
   create an Incident;
5. verify Overview aggregates repeated matches and preserves drill-down IDs;
6. verify cleanup leaves no test listener/process running and does not remove unrelated data.

The checks must not use destructive payloads, persistence, credential attacks, privilege escalation,
external targets, endpoint isolation, or blocking. AegisX currently has no production rules for
ransomware, brute force, port scanning, persistence, DNS, or Wi-Fi attacks. Those behaviors therefore
cannot be claimed as detected or prevented by this acceptance test. Polling may also miss activity
that starts and ends between complete snapshots; the result must be reported honestly.

## Verification requirements

Repository tests must cover:

- only `OPEN` and `INVESTIGATING` Incidents appear in the attention queue;
- resolved Incidents are excluded;
- severity, risk, timestamp, and ID tie-break ordering;
- Detection aggregation by device, rule, severity, and score;
- many `PROCESS_STARTED` rows produce one summary group without losing stored rows;
- the exact inclusive 24-hour boundary;
- low `LISTENER_OPENED` evidence does not become an Incident;
- every aggregate and detail query is bounded and raw payload/token fields are absent;
- a failed refresh retains the prior snapshot and marks it stale;
- a first-load failure displays unavailable rather than zero;
- empty-state wording avoids a safety or malware verdict;
- Incident and Detection-group selection uses immutable IDs and correct filters.

At least one real PostgreSQL integration test must validate aggregation, time boundaries, and sorting.
Textual pilot tests validate mount, default Overview selection, summary rendering, navigation, empty
state, and failure state. Full API, agent, launcher, PostgreSQL, Ruff, strict mypy, Alembic, Compose,
and git checks run before handoff. The controlled real-machine checks run last and their exact
observations and limitations are reported.

## Out of scope

- new Detection or correlation strategies;
- Incident promotion-policy changes;
- Decision/Policy or response execution;
- attack blocking, endpoint isolation, or remediation;
- AI analysis;
- web UI, notifications, or WebSockets;
- changing polling into kernel-level or event-driven real-time telemetry;
- retention-policy changes or evidence deletion;
- production attack simulation or claims beyond implemented telemetry semantics.

## Success criteria

An operator can open `aegisx run`, see active work before historical volume, understand that rule
matches are not attacks, inspect a compact 24-hour signal summary, and trace any displayed item back
to immutable evidence. The implementation reduces attention overload without hiding limitations,
discarding evidence, or creating a new security verdict.
