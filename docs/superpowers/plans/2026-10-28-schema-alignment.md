# Schema Constraint Alignment Implementation Plan

> For agentic workers: execute inline with superpowers:executing-plans and TDD.

Goal: make Alembic check agree with existing Event model constraint names without
rewriting historical migration0007, changing checks, or losing evidence.
Architecture: add one reversible metadata-only PostgreSQL migration0008; preserve
all Events/Detections/identities/indexes. Never migrate the live database here.
Spec: user-approved next-step sequence in chat; existing models and migration0007.
Tech stack: Alembic, PostgreSQL17, SQLAlchemy2, Python3.12.

## Constraints / review focus

- Separate narrow branch; preserve main's unrelated changes and current service.
- Existing double-prefixed names and already-canonical names must be supported.
- Ambiguous/missing checks fail closed transactionally, not dropped/recreated.
- Upgrade/downgrade preserve data, evidence links and actual negative-value rejection.
- Lock waiting is bounded; old migration round trips must finish at new head.

### Task 1: reproduce and repair

- [x] Baseline API tests; dedicated PostgreSQL DB only.
- [x] RED real-PG test: upgrade0007, insert linked Device/Event/Detection and record
  definitions/identity; upgradehead expects canonical names and Alembiccheck clean.
- [x] Add0008 rename migration; preserve0007; bounded transaction lock timeout.
- [x] Verify downgrade0008→0007 restores old names and keeps data; reupgrade.
- [x] Test pre-canonical and ambiguous/missing states; reject negative timestamps.

### Task 2: verify and publish narrow fix

- [x] Update migration head expectations and integration round trips to end at head.
- [x] Full API/PostgreSQL, Ruff format/check, strict mypy, current/heads/check.
- [ ] Update progress/map with actual results; commit and publish only this fix.

Then continue separately to actual VM installer acceptance and credential integration.
No daily-host helper or privilege changes. User explicitly approved continuous
execution; no additional plan/ordinary implementation approval is requested.
