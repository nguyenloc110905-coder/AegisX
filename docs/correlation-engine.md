# Correlation Engine

Status: the original Milestone5A listener strategy is unchanged. Candidate branch
`feature/exec-credential-sequence` adds `EXEC_CONTEXT_THEN_EUID_ZERO` below. Both
produce a `CorrelationCandidate`, not an Incident or an attack conclusion. The
new strategy's real VM acceptance is pending.

`PROCESS_LISTENER_ACTIVITY` consumes a `LISTENER_OPENED` Detection derived from
`network.listener_opened` plus a recent raw `process.started` Event. Ordinary process lifecycle no
longer creates a default score-zero Detection. Historical `LISTENER_OBSERVED` rows remain stored and
are ignored by the current strategy.

## Concept boundary

```text
Event       = validated technical observation
Detection   = deterministic rule match over one Event
Correlation = evidence-supported relationship among Events and Detections
Incident    = separately policy-promoted security workflow; foundation implemented
```

Correlation can now state that a listener endpoint appeared between complete snapshots, but never
calls that evidence malicious, a backdoor, or an attack. The implemented Candidate has low
confidence and neutral wording. The Incident foundation is separate and has no production policy
that promotes this Candidate. AI, notifications, response execution, web/desktop UI, ransomware,
brute-force, port-scan, persistence, DNS, Wi-Fi, and later detection packs remain out of scope.

## Ingestion and failure boundary

```text
validated Event -> Detection Engine -> Event + Detection flush
  -> nested correlation savepoint -> optional CorrelationCandidate
  -> outer commit
```

`TelemetryIngestionService` remains the application transaction boundary. It skips duplicate Event UUIDs before detection and correlation, flushes authoritative Event and Detection rows, then runs correlation inside `session.begin_nested()`.

If correlation succeeds, its Candidate rows join the outer commit. If strategy evaluation, correlation querying, Candidate insertion, association insertion, or savepoint release fails, only the nested savepoint is rolled back. The service captures that outcome, commits the already valid Event and Detection evidence, and only then logs `correlation_outcome` with `outcome=failed` and `evidence_committed=true`. If the authoritative outer commit fails, it emits no claim that evidence survived. Validation, Event/Detection persistence, flush, or outer-commit failures remain authoritative ingestion failures.

Every attempted correlation logs selected `strategy_ids`, safe `device_id`, `outcome` (`candidate_created`, `no_candidate`, or `failed`), and `evidence_committed=true` after commit. Success also records `candidate_count`; failure records only the exception class as `failure_category`. Logs exclude bearer tokens, command lines, event UUID lists, metadata, raw telemetry, and exception messages/stacks that could contain payload values. Logging configuration keeps bound loggers reconfigurable instead of caching stale processors.

There is no reconciliation worker. A correlation-only failure leaves valid evidence queryable but can leave its Candidate absent until later reconciliation is implemented or another eligible new Detection triggers evaluation.

## Implemented strategy

`ProcessListenerActivityStrategy` (`PROCESS_LISTENER_ACTIVITY`) relates one raw process-start Event
and one `LISTENER_OPENED` Detection only when their Events:

- belong to the same device;
- have the same positive PID;
- provide a valid, timezone-aware process `started_at` value;
- put the process Event at or before the listener observation; and
- fit the configured inclusive window.

`Settings.correlation_window_seconds` is the single configuration source: default 300 seconds, bounded from 1 to 86,400. The inclusive rule is:

```text
process_event.timestamp <= listener_event.timestamp
listener_event.timestamp - process_event.timestamp <= configured window
```

For polling Events, eligible starts use legacy canonical identity `(device_id, pid, started_at)`.
Realtime `process_ebpf` Events instead use
`(device_id, boot_id, pid, process_start_time_ns)`, so PID reuse and reboot remain distinct without
converting kernel boottime into wall-clock identity. A result is emitted only when exactly one
distinct eligible identity remains. Two identities inside the window are ambiguous and produce no
Candidate; an old PID reuse outside the window is not eligible and cannot create ambiguity. PID
alone is never permanent. Because listener evidence does not itself include process create time,
confidence stays `low`.

The strategy chooses the earliest eligible listener-open transition for an identity. The deterministic key is SHA-256 of the strategy ID and canonical process identity. It can therefore create at most one Candidate per `(strategy_id, device_id, pid, started_at)`.

## Persistence, evidence, and idempotency

Alembic revision `0004_correlation_foundation` creates `correlation_candidates` with a UUID primary key, globally unique 64-character correlation key, Device FK, strategy ID, start/end timestamps, low/medium/high confidence, bounded `0..100` aggregate score, neutral reason, and creation timestamp. It also creates:

- `correlation_candidate_detections`, with Candidate/Detection foreign keys and a composite primary key;
- `correlation_candidate_events`, with Candidate/Event foreign keys and a composite primary key.

The Candidate stores the listener Detection plus both process/listener Events; it is intentionally
not an Incident. Existing correlation keys are checked before insertion and the database uniqueness
constraint protects retries. Once the first Candidate for an identity exists, additional listener
transitions and duplicate retries do not append evidence, change timestamps, or increase the score.
This prevents artificial chains and score inflation, but intentionally loses per-listener timeline
detail until later lifecycle semantics exist. Repeated snapshots do not generate `LISTENER_OPENED`.

The model persistence test presently verifies reverse relationships using objects still held in the same SQLAlchemy identity map; a separate-session round-trip assertion is deferred. This does not change the database constraints or integration coverage, but it is weaker ORM test evidence than a fresh-session reload.

## Score and reason semantics

Candidate score is `min(100, sum(score_contribution))` over unique Detection IDs. It is a traceable
internal heuristic, not malware probability, attack confidence, or final device risk. The current
Candidate scores 5 from its one `LISTENER_OPENED` Detection; the raw process Event adds context but
no score. Repeated or duplicate Detection IDs count once.

`CorrelationResult.reason` is now required and persisted by the shared service.
The listener's exact existing wording remains: `A listener-open transition was
associated with the recently started process identity.` New strategies supply
their own reasons; a credential sequence is never described as a listener.

## Exec context followed by leader EUID zero (candidate branch)

`EXEC_CONTEXT_THEN_EUID_ZERO` uses existing `EXEC_TEMP_PATH`/`EXEC_FD_PATH` and
`EFFECTIVE_UID_ZERO_TRANSITION` Detections, revalidated against their source
Events. Exact identity is device+boot+PID+process_start_time_ns. Credential events
are task scoped: only tid==pid with matching task/process start time is eligible.
Nonleader changes remain stored but are not assigned to the leader.

Exec kernel time must precede or equal credential **entry** time by at most the
existing inclusive correlation window (default300seconds). Integer ns arithmetic
avoids rounding and wall-time lookup errors. Both Event wall timestamps must be
aware/nondecreasing for a coherent stored interval. Real UID is not effective UID.
Neither event alone, unrelated incarnations, namespaces or out-of-window evidence
can create this Candidate. Querying is triggered by either newly accepted member,
so reverse/offline delivery across batches works too.

The Candidate references exactly the two Events and their two Detections, has
confidence low and score20 (10+10), and states authorization/causality are unknown.
An intervening exec, legitimate privileged tool or missing event is possible;
this is not proof that the earlier file remained active or caused exploitation.
There is no new Incident promotion policy, approval or response execution.

One immutable Candidate per strategy/canonical incarnation avoids repeated
snapshots/execs inflating scores. Earliest eligible kernel-ordered pair containing
a new Detection wins among currently visible evidence, with UUID tie breakers.
Later arrivals do not replace/append it; different arrival histories may retain
different valid initial pairs. This intentionally loses later timeline detail.

The loader materializes at most128matching Detections per identity and32anchor
identities per call, using canonical identity plus kernel-time predicates. It
requests one sentinel row beyond the limit and refuses rather than silently
evaluating truncated evidence. SQL credential entry time is cast to BIGINT, not
32-bit INTEGER. These are result/identity bounds, not a measured CPU/query-time
guarantee; a hot identity can still require database scanning/sorting.

Excess raises `CorrelationEvidenceLimitExceededError` in the existing correlation
savepoint. That call's entire Candidate work, including listener work, rolls back;
Event/Detection evidence still commits. Existing bounded logs expose failure and
evidence_committed. Duplicate-only retry does not repair a missing Candidate; no
background reconciliation worker was added. No schema migration is needed.

## Deliberate limits

- No Candidate is produced for different devices, different PIDs, listener-before-process ordering, invalid/missing `started_at`, out-of-window evidence, or ambiguous eligible identities.
- A benign Python development listener can produce at most one low-confidence, score-5 Candidate for a process incarnation. It is not labeled suspicious or malicious and no current production policy promotes it to an Incident.
- There is no Candidate API, background reconciliation, timeline expansion, device-risk aggregate, AI, web/desktop UI, notification, or response behavior.
