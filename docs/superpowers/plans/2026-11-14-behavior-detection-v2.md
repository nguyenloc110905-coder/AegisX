# Behavior Detection v2 Implementation Plan

User delegated execution for a three-hour bounded feature delivery.
Spec: `docs/superpowers/specs/2026-11-14-behavior-detection-v2-design.md`.

## Global constraints

No new privileged collector, no migrations/infrastructure, no fake certainty or
family attribution, no auto response, no destructive native tests. Existing 6A
workflow/disposition and authoritative-evidence transaction boundaries survive.

## Independent work (parallel, disjoint files)

1. Command rule pack: new `detection/rules/command_line.py`, tests only.
   Export `command_line_rules()` and `BEHAVIOR_DIMENSIONS`; stable IDs/scores/spec.
   RED→GREEN for all 14 predicates plus benign/malformed/help/comment controls.
2. Snapshot evidence: API schema event discriminator, agent process tracker and
   coordinator/runner invocation. Exact new Event contract from spec. Tests for
   unchanged/changed/restart/incomplete/truncated/retry behavior. No rule files.
3. Risk/promotion: new `detection/behavior_risk.py`, `services/behavior.py`,
   `incident/behavior_policy.py`; narrowly integrate correlation service and
   IncidentService. Static ID/dimension contract from spec, no dependency on task1
   module required. Test repeat resistance, promotion/idempotency/isolation.

Every implementer must write tests first, record failing output, implement minimal
code, run package-focused verification, and report exact files/results. No commits,
checkout, host restart or access to daily database from child agents.

## Main integration and acceptance

- Run baseline API/agent tests with absolute target PYTHONPATH in reused venv.
- Register rule pack; integrate observation schema/behavior policy deliberately.
- Add readable Vietnamese reason/priority guidance for new matches, no UI rewrite.
- Full API/agent tests + Ruff format/check + strict mypy.
- Dedicated PostgreSQL tests for high-risk ingest→Candidate→Incident, duplicate
  replay and valid evidence surviving promotion failure; Alembic current/heads.
- Safe loopback Bash/Python fixtures, no command ever sent by the sink. Verify
  real snapshot observation and actual persisted Incident; report coverage limits.
- Independent whole-patch review, fix Important/Critical findings, repeat checks.
- Scoped logical commits, usable checkout/demo instructions, explicit remaining
  limitations and source references. No automatic push or unrelated branch merge.

## Review focus

- Match command intent, not arbitrary strings/echo/help/comments.
- Complete/trusted-source observations only; truncation and mutable argv limits.
- No risk inflation through repetition/overlapping rules.
- No loss of Events/Detections when correlation/promotion fails.
- Same process-incarnation/device evidence, dedup and frozen Incident preservation.
