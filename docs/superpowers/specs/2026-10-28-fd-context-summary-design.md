# FD context summary — bounded first slice

User approved continuous work and opted out of routine design questions. This is
the implementer's conservative choice, not a newly approved threat policy.

Intent: make repeated FD-path matches inspectable without hiding or relabeling
evidence. Alternatives: suppress/allowlist paths (unsafe attribution); collect
resolved kernel file provenance (new collector/design gate); read-only grouping
of existing facts (chosen first, no privilege or evidence-schema change).

Add `aegisx fd-summary [--device UUID] [--since ISO] [--until ISO]
[--limit 1..200] [--scan-limit 1..20000] [--json]`. Default UTC trailing24hours;
explicit ranges at most7days, half-open [since,until). Reject invalid/naive/reversed
times and invalid bounds before querying. Default group limit50 and scan limit20000.

Stream latest matching Detections, ordered timestamp descending/id ascending,
with one lookahead row to detect truncation. Group by device, persisted severity/
score, real UID context(zero/nonzero/unknown) and lexical FD path family(dev_fd,
proc_self_fd,proc_thread_self_fd,proc_pid_fd,unclassified). Grouping is for navigation,
NOT process identity or executable identity. Counts are of the examined slice,
never advertised as full-window totals when truncated. No sum of risk contributions.

Count distinct valid process incarnations using device+boot+PID+start_ns, never PID
alone. Missing/malformed source, identity or UID remains explicitly unknown. Join
Event using both source ID and same device; missing/mismatched evidence is retained
in an unclassified group rather than excluded. Return first/last timestamps, match
counts, identity-unknown counts, and a deterministic sample Detection/Event link.
No arbitrary JSON, arguments, tokens, device names or full untrusted paths emitted.

Bound scan20k, fetch batches500, group output200; sort count descending with stable
ties. Expose examined count, scan/group truncation, group count and explicit window.
Existing15s CLI timeout and sanitized failures remain. No DB writes, migrations,
services started, helper privileges, rule changes, old rescore, suppression,
correlation, Incident, response, AI or UI change. A read-only summary improves
triage, not malware classification or the underlying false-positive rate.

Required verification: real SQLite and PostgreSQL, repeated matches, PID reuse/
boot/device separation, UID bool/string/missing rejection, malformed paths and
cross-device/missing evidence, time boundaries, stable ties, both truncation flags,
benign FD fixture remaining low/10, no writes/secrets; actual CLI JSON/text/error
and launcher delegation. Full API/agent/launcher/Rust and lint/type/migrations.
