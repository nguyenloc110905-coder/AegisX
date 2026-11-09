# Readable detection output — bounded approved delivery

## Intent and authority

The user approved source upgrades for research-backed behavioral detection,
meaningful assessment and separate operator/developer feedback. This small slice
implements the feedback portion only. It does not claim new malware coverage.

## Approaches

Keep raw JSON as the default (rejected: the user cannot interpret it); introduce a
new UI (rejected: out of scope); render existing projections as concise Vietnamese
text while preserving explicit `--json` (selected implementation approach).

## Contract

- `status` and `watch` default to readable text with database state, exact local
  runtime summary, enrolled/recent/stale device counts, attention count and signal
  counts. They must not say a machine is safe based on zero matches or zero Incidents.
- `detections` default to compact numbered explanations using existing projected
  fields. Label the value `Điểm đóng góp`, not an aggregate risk score or probability.
  Explain the six currently enabled rules in Vietnamese with rule-specific limits.
  Retain rule ID, severity, timestamp, device ID and exact source/detection UUIDs in
  copyable detail commands. Explain that a match is evidence, not a confirmed family.
- Unknown rules must get a generic factual fallback, not fabricated semantics or a
  recommendation based on a known rule's identity. Do not translate raw reason
  strings into new facts; keep them available through exact existing JSON/detail.
- Show truncation/pagination clearly, including `has_more` and the next offset.
  Empty results describe only the selected query, not assurance of safety.
- `show detection` default gets the same explanation and developer detail links.
  Other list/details and fd-summary retain their current rendering in this slice.
- `--json` output data/schema/order/escaping and exit codes remain unchanged for
  every command. It is the developer/machine-readable interface. No extra text on
  stdout in JSON mode, no unbounded fields or raw telemetry added.
- Never print active terminal controls from any projected value, including newline,
  ESC and bidi/format controls. No additional queries, writes, service startup,
  dependency installation, sudo, collector, policy, migration or score changes.

## Scope and acceptance

New small `operator/presentation.py` renders text only; CLI dispatches to it after
the JSON branch. Tests cover six rule explanations, unknown rules, pagination,
empty lists, missing detail, unhealthy/unknown runtime, score naming and hostile
terminal strings. Existing real subprocess SQLite CLI tests must remain green.
Run full API tests (report external-service skips explicitly), Ruff/format and
strict mypy. No native capture claim follows from presentation tests.
