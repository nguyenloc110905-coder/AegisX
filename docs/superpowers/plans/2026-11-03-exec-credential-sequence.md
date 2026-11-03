# Exec credential sequence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Persist one bounded, explainable exec-context/leader-credential sequence without automatic Incident promotion.

**Architecture:** Existing pure strategy registry, SQL evidence loader, savepoint and Candidate associations. Extend result reason contract, preserve listener semantics.

**Tech Stack:** Python3.12, Pydantic, SQLAlchemy, PostgreSQL, pytest.

**Spec:** `docs/superpowers/specs/2026-11-03-exec-credential-sequence-design.md`

## Global Constraints

- Exact canonical identity, leader-only credential scope, integer kernel ordering.
- Existing correlation window300default/1..86400; no new collector/privileges.
- One Candidate per strategy/incarnation, confidence low, score20, two exact evidence pairs.
-32anchor identities and128Detections/identity; overflow fails correlation savepoint only.
- No migration, historical-only promotion, Incident policy, response or native claim.

## Review Focus

- Both offline arrival orders must work without timestamp-based query loss.
- Kernel entry time, not credential completion time, bounds preceding exec.
- Nonleader credential changes must not be assigned to the leader.
- A benign/authorized sequence remains uncertain, not confirmed escalation.
- Query bounds and failure preserve committed Event/Detection evidence.

### Task 1: Pure strategy and reason contract

**Files:** create `apps/api/src/aegisx_api/correlation/strategies/exec_credentials.py`,
`apps/api/tests/correlation/test_exec_credentials.py`; modify correlation/types.py,
defaults.py, listener strategy and engine test fixture under apps/api.

**Interfaces:** `ExecCredentialSequenceStrategy.evaluate(evidence, window)` returns
tuple[CorrelationResult,...]; `CorrelationResult.reason: str` is required.

- [x] Write positive test through the default engine; run `uv run --project apps/api pytest apps/api/tests/correlation -q` and observe missing result failure.
- [x] Add identity/window/leader/source/ordering/benign/dedup boundary cases.
- [x] Implement strategy, register it, and supply neutral reason in both strategies;
  update test result factory for required reason. Expected: correlation suite green.
- [x] Commit `feat(correlation): evaluate exact exec and credential sequences`.

### Task 2: Bounded persistence and handoff

**Files:** create services/exec_credential_evidence.py and integration/test_exec_credential_sequence.py
under apps/api; modify services/correlation.py; docs/correlation-engine.md,
docs/progress.md, docs/implementation-map.md, docs/aegisx-cli-manual.md.

**Interfaces:** async `load_exec_credential_detections(session, device_id, new_detections, window)`
returns tuple[Detection,...] with eager source Events; raises CorrelationEvidenceLimitExceededError.

- [x] Write real HTTP/database tests for both arrival orders, duplicate-only replay,
  exact pair links/reason, no Incident and failure isolation; observe absence before wiring.
- [x] Add identity32/33 and row128/129 refusal cases against real session/query behavior.
- [x] Implement bounded indexed lookup and shared Candidate persistence, keeping the
  old listener path/wording unchanged and rejecting results without new evidence.
- [x] Run API/PostgreSQL, agent and launcher suites, Ruff/format/mypy, migrations,
  Compose/foundation and whitespace. Expected: green, native gates explicitly skipped.
- [x] One fresh whole-branch review; fix material findings through RED-to-GREEN tests.
- [x] Document counts, semantics/limitations, CLI inspection and pending new native VM;
  commit `feat(correlation): persist bounded exec credential evidence sequences`.

Implementation/automated review complete; one Minor test gap is explicitly
deferred in the validation report. Native VM acceptance, integration and remote
publication remain pending; checked tasks do not certify them.
