# Exec context followed by effective-UID-zero sequence

## Intent and selected approach

Continue Detection v1 while the user's new VM is being prepared. Use existing
stored Events/Detections to expose a bounded multi-event relationship instead of
adding another collector or many single-signal rules. A separate strategy in the
existing correlation engine is selected over a new stateful in-memory engine:
PostgreSQL evidence already survives restarts and offline replay. This is a scoped
engineering decision under the user's delegated implementation direction.

## Exact conditions

Strategy `EXEC_CONTEXT_THEN_EUID_ZERO` relates a validated `EXEC_TEMP_PATH` or
`EXEC_FD_PATH` Detection with an `EFFECTIVE_UID_ZERO_TRANSITION` Detection.
Re-evaluate each supported rule against its source Event; reject source/ID/device
inconsistencies. Exec must be process_ebpf/process.exec_observed; credentials must
be process_ebpf_credentials/process.credentials_changed. No polling/PID-only join.

Identity must match `(device_id, boot_id, pid, process_start_time_ns)`. Credential
scope is task, so require the leader: tid==pid and task_start_time_ns equals
process_start_time_ns. Nonleader changes remain authoritative standalone evidence
but are not silently attributed to the exec process leader. Both credential
snapshots must be in the same initial user namespace, before.euid!=0, after.euid0.
Do not confuse the exec's real UID with effective UID.

Require exec.kernel_event_time_ns <= credential.kernel_entry_time_ns and inclusive
difference <= configured correlation window. Use integer nanoseconds, not wall
time or float conversion. Reuse `Settings.correlation_window_seconds` (default300,
bounds1..86400). Wall timestamps must also be aware and nondecreasing to produce a
coherent stored interval; ambiguous/regressed cases are deferred, never guessed.

The relationship does NOT prove the earlier file caused the credential change,
that the exec image remained unchanged, maliciousness, authorization failure or
exploitation. An intervening legitimate exec or missing capture is possible.
Unknown coverage is not a claim of a complete timeline. Failed execs cannot match.

## Selection, persistence and failure

At most one immutable Candidate per strategy/canonical process incarnation. Choose
the earliest ordered eligible pair containing new evidence, with UUID
tie breakers; deduplicate Detection IDs. Later repeats do not append or inflate.
Across differing arrival histories the retained pair can differ; the first
persisted evidence stays authoritative. This deliberately loses later timeline
detail, like the existing foundation; it is not universal history determinism.

Either member arriving last triggers lookup, including separate batches and
reverse/offline delivery. Candidate must include a newly accepted Detection; do
not generate historical-only Candidates on unrelated input. Look up by promoted
canonical identity and kernel time. Bound to32anchor identities per call and128
eligible Detections per identity; excess raises CorrelationEvidenceLimitExceededError
inside the existing savepoint. Authoritative Events/Detections still commit and
existing bounded failure logs expose the refusal; no unbounded materialization or
silent partial PASS. This is not a query CPU/latency guarantee. A transient
failure is not repaired by duplicate-only replay;
there is still no reconciliation worker.

Result: low confidence, score20 from the two existing low/10 Detections, not a
probability or confirmed threat. Both Events and Detections are referenced. Add a
required human-readable `reason` to CorrelationResult and preserve the existing
listener reason exactly; no listener strategy behavior change. Reuse schema0004
and uniqueness protection, no migration. No new Incident promotion or response.

## Verification and native gate

Pure tests: positive, window inclusive/exclusive, reverse input order, mismatched
device/boot/PID/start, nonleader, malformed sources/rules, wall-clock regression,
real-UID versus EUID, benign sequence remains low, repeated evidence stable.
HTTP/SQLite/PostgreSQL: both arrival orders, duplicates, persisted exact evidence
and reason, distinct boot/PID reuse, limit refusal and authoritative commit,
listener regression. Full suites/lint/strict types and one independent review.

New VM acceptance remains pending. Do not create setuid fixtures, run exploits,
or change sudo policy to manufacture a positive case without a separately scoped
lab recipe. Synthetic successful correlation is not native attack detection.
