# CLI-first operator interface

Approved in chat on 2026-10-23: remove the TUI and replace its useful operator
functions with CLI commands. Core collection, detection, correlation, Incident
workflow, persistence and privilege boundaries must not change.

## Approach

Do not merely hide the TUI (retains maintenance/dependency costs), and do not
delete evidence access before replacing it. Preserve the existing read-only
queries/runtime health reader in an `operator` package; replace Textual with a
bounded command interface. No web/app, AI, response execution or new rules.

## Contract

- `aegisx run` runs API/agent in the foreground with logs and Ctrl+C cleanup.
  Keep `--no-ui` as a deprecated no-op for compatibility. No console child.
- `status`, `devices`, `events`, `detections`, `candidates`, `incidents`,
  `show <device|event|detection|candidate|incident> <uuid>`, `watch`.
- Lists accept `--limit` (default50, maximum200), `--offset` (0..100000),
  `--device` UUID and timezone-aware inclusive `--since`/`--until` where relevant.
  Events/Detections/Incidents accept exact `--severity`; Detections accept
  `--rule`, Events accept `--event-type`, Incidents accept `--status`.
  Reject unsupported filters rather than silently ignoring them.
- `--json` emits one versioned JSON document per invocation; watch emits NDJSON
  summaries every5seconds by default, minimum2seconds, with optional `--count`.
  Watch is sampled status, NOT an all-events delivery stream. No terminal redraw.
- Preserve runtime coverage warnings, stale/disabled devices, stored evidence
  counts and overview semantics. Zero matches never means a healthy collector.
- Show evidence references (including candidate/incident associations) and
  Incident status transitions. Bound relationship pages at200 with explicit
  truncation metadata. No mutable Incident operations in this change.
- Read commands do not start Compose/services, run migrations, request sudo or
  acquire the run lock. Invoke the prepared API interpreter in the foreground;
  no captured unbounded watch output. Missing preparation/database refuses with
  sanitized diagnostic, not a database URL/token dump.
- Explicit output column allowlists; no device token digests, arbitrary Event
  data/metadata, environment dumps or implicit relationship traversal. Human
  output escapes control characters to prevent terminal escape injection.
- CLI exit codes:0success,1dependency/database/runtime failure,2usage,
  4object not found,130interrupted. Empty lists are successful with health caveat.
- Remove Textual, the console executable/app and UI-only tests after replacement;
  retain read-only query/runtime tests under operator names. Existing scripts
  must import operator code without requiring a TUI package.

## Verification

TDD for headless lifecycle, filtering/pagination, exact evidence links, JSON,
invalid input, stale status, bounded watch/interruption and safe errors. Run API,
agent, launcher suites, real dedicated PostgreSQL tests, Ruff, strict mypy,
migration/Compose checks. Do not mutate the development evidence database.
Work on a separate branch; keep unrelated dirty main files intact. Installed
launcher refresh is a separate explicit handoff, not an inferred claim.
