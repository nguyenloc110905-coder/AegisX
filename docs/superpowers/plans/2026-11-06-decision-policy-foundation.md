# Decision / Policy Foundation Implementation Plan

Execution status: all four tasks implemented, verified and independently reviewed. Whole-branch
review accepted source90d6ddf for the non-executing slice; November9 handoff is documentation-only.
See [verification and limits](../../validation/2026-11-08-decision-policy-foundation.md).
No merge/push, daily installation, approval authentication or response execution is included.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Persist explainable, deterministic recommendations for an existing Incident and expose explicit CLI evaluation/inspection, without performing a response action.

**Architecture:** Pure policy registry/engine consumes an immutable bounded evidence snapshot. A separate service owns repeatable-read evaluation/audit transactions; a dedicated CLI distinguishes evaluation writes from read-only inspection. No ingestion hook or change to6A.

**Tech Stack:** Python3.12, Pydantic, SQLAlchemy async, PostgreSQL17, Alembic, argparse, pytest.

**Spec:** `docs/superpowers/specs/2026-11-06-human-confirmed-cli-response-design.md`

## Global Constraints

- Only local installer-account approval direction is selected; approval authentication itself is not implemented here.
- No approve/execute command, sudo, kill, block, isolation, extra helper permission, remote API, AI or UI.
- Preserve accepted6A status/disposition/promotion semantics and all authoritative evidence.
- Outcomes exactly NO_SECURITY_ACTION/HUMAN_REVIEW/BLOCKED; actions NONE/MANUAL_REVIEW; execution_supported=false.
- Initial policy HUMAN_REVIEW_ONLY version1; no invented attack policy or production promotion policy.
- At most1000 total Event/Detection/Candidate evidence references; reject excess before materializing full data.
- Idempotency includes input facts/membership, registry/policy configuration and evaluator version, not Incident.version alone.
- At most2 retries after the first attempt for serialization/concurrent-insert conflicts; other DB failures do not retry blindly.
- RESTRICT audit/evidence relationships; no retention-duration change, evidence backfill or historical rescore.
- Plan is a review artifact, not permission to implement approval or execution.

## Review Focus

- Evidence membership changes without an Incident version bump must change the key (Task2).
- Unknown policy must not masquerade as a resolved policy or crash persistence (Tasks1/3).
- Concurrent identical evaluations and serialization retries must return one immutable record (Task3).
- Reference caps, cross-device evidence and partial chains must fail closed without partial actionable assessments (Tasks2/3).
- CLI evaluation is a write, but inspection must stay read-only and never imply execution/approval (Task4).

## Files and interfaces

New `apps/api/src/aegisx_api/decision/`: `types.py` immutable contracts, `policy.py` abstraction,
`registry.py` immutable resolution, `engine.py` pure evaluation, `defaults.py` safe built-in policy,
`snapshot.py` bounded projection/digest, `cli.py` dedicated CLI. Each package includes `__init__.py`.
New `models/decision.py`, `services/decision.py`, migration0009 and matching tests. Modify model
exports and launcher dispatch only where needed. Do not move or refactor existing Incident code.

Contract names used throughout:

- `PolicyRef(policy_id: str, policy_version: int)`.
- `EvidenceRef(kind, id: UUID, device_id: UUID, fact_digest: str)`; kind Event/Detection/Candidate.
- `IncidentAssessment`: id/device UUIDs, observed version, status/disposition, severity/risk/confidence,
  risk calculation version, promotion policy identity/thresholds and evidence time bounds.
- `DecisionSnapshot(assessment: IncidentAssessment, evidence: tuple[EvidenceRef, ...])`.
- `PolicyResolution`: requested reference, resolved immutable policy/config or explicit unresolved reason.
- `DecisionResult`: outcome/action/reason codes/readable reasons and execution_supported=false.
- `EvaluationReceipt(evaluation_id: UUID, reused: bool, result: DecisionResult)`.

Use frozen typed values; raw telemetry is not a reason template or shell input. Strict policy
configuration validates versions, optional severity/confidence order and0–100 risk thresholds,
rejecting bool/string coercion. Unknown/malformed policy data remains distinct from valid config.

### Task 1: Pure policy contracts and conservative default

**Files:** create `decision/{__init__,types,policy,registry,engine,defaults}.py` and
`tests/decision/test_engine.py`.

**Interfaces:** `DecisionPolicy.evaluate(snapshot: DecisionSnapshot) -> DecisionResult`;
`DecisionPolicyRegistry.resolve(requested: PolicyRef) -> PolicyResolution`;
`DecisionEngine.evaluate(snapshot: DecisionSnapshot, resolution: PolicyResolution) -> DecisionResult`;
`create_default_decision_engine() -> DecisionEngine` with immutable HUMAN_REVIEW_ONLY v1.

- [x] Write real unit tests asserting active UNDETERMINED → HUMAN_REVIEW/MANUAL_REVIEW;
  active CONFIRMED_THREAT still → HUMAN_REVIEW, never execute; RESOLVED or BENIGN/FALSE_POSITIVE
  → NO_SECURITY_ACTION/NONE. Every result has execution_supported=false.

  ```python
  assert result.outcome == "HUMAN_REVIEW"
  assert result.recommended_action == "MANUAL_REVIEW"
  assert result.execution_supported is False
  ```
- [x] Test unknown reference → BLOCKED with requested identity retained; duplicate registry keys,
  ambiguous selection, malformed policy thresholds and invalid assessment fail closed. Pin risk
  thresholds0/100 valid and-1/101/True/"30" invalid without inventing a production threshold.
- [x] Run `PYTHONPATH=src uv run --project apps/api pytest apps/api/tests/decision/test_engine.py -q`;
  observe RED for missing contracts/results, not a fixture error.
- [x] Implement only the interfaces above. Policies remain pure; no database, clock, PID operations
  or IncidentPromotionPolicy reuse. Unknown policy reasons must not claim a resolved policy exists.
- [x] Rerun focused tests GREEN, then the full API suite with a dedicated PostgreSQL URL.
- [x] Commit `feat(decision): add deterministic human-review policy foundation`.

### Task 2: Bounded consistent snapshot and canonical identity

**Files:** create `decision/snapshot.py`, `tests/decision/test_snapshot.py` and
`tests/integration/test_postgres_decision_snapshot.py`.

**Interfaces:** `load_snapshot(session: AsyncSession, incident_id: UUID, *, max_references: int = 1000) -> DecisionSnapshot`;
`input_digest(snapshot: DecisionSnapshot, resolution: PolicyResolution, registry_digest: str) -> str`;
`evaluation_key(input_digest: str, *, evaluator_version: int = 1) -> str`.
Missing Incident/over-limit/invalid graph raise distinct bounded domain errors, never a partial snapshot.

- [x] Write tests using existing6A test-only fixtures. Require consistent assessment/evidence;
  reject cross-device membership, missing Detection source Event and broken Candidate evidence.
  Test total1000 succeeds,1001 fails before fetching full payloads; use LIMIT1001/count guards.
- [x] Pin equal inputs in different query order to the same64-character digest; membership change
  with unchanged Incident.version changes it; changes to assessment/policy/config/evaluator change
  identity. Evaluation time and CLI formatting must not change identity.

  ```python
  assert digest_before == digest_reordered
  assert digest_before != digest_membership_changed
  assert len(digest_before) == 64
  ```
- [x] Run snapshot tests RED. Implement sorted typed projections and SHA256 canonical UTF-8 JSON
  with stable UTC/UUID/integer representation. Hash immutable facts used, but never store raw secret
  payloads in the explanation snapshot. Caller owns transaction isolation, not this loader.
- [x] Run focused SQLite/pure and real PostgreSQL snapshot tests GREEN, then full API suite.
- [x] Commit `feat(decision): snapshot bounded incident evidence deterministically`.

### Task 3: Immutable evaluation persistence and transactional service

**Files:** create `models/decision.py`, `services/decision.py`,
`alembic/versions/0009_decision_foundation.py`, `tests/decision/test_service.py`,
`tests/integration/test_postgres_decision.py`; modify `models/__init__.py` and migration tests.

**Interfaces:** `DecisionEvaluation` model with spec fields and three FK evidence association tables;
`DecisionService(engine: AsyncEngine, policy_engine: DecisionEngine)`;
`await service.evaluate(incident_id: UUID, requested: PolicyRef, actor_context: str) -> EvaluationReceipt`;
`await service.get(evaluation_id: UUID) -> DecisionEvaluation | None` (eager bounded evidence IDs).
Actor context is diagnostic, not approval authentication or an arbitrary authority claim.

- [x] Write PostgreSQL tests for same-key reuse, immutable snapshots/reasons, exact evidence links,
  correct no-action/review/blocked outcomes and RESTRICT deletion. For unresolved policy store
  requested ID/version separately, resolved identity/config nullable with an explicit unresolved
  marker; enforce pair/null/outcome consistency. Do not invent a valid resolved artifact.
- [x] Write two concurrent identical evaluations → one row/same UUID; changed membership without
  Incident version bump → distinct evaluation; committed evidence survives policy/insert/COMMIT
  failures unchanged. Missing Incident and reference-limit failure create no evaluation rows.

  ```python
  assert first.evaluation_id == concurrent.evaluation_id
  assert stored_count == 1
  assert authoritative_ids_after == authoritative_ids_before
  ```
- [x] Pin retry budget: initial attempt plus at most2 whole-transaction retries for serialization
  or an invisible concurrent unique-conflict row; exhaustion errors, no success message. Other
  failures do not retry. Confirm no Event/Detection/Incident writes through SQL observation.
- [x] Run tests RED, implement model/migration and separate REPEATABLE READ transactions using
  Task2 snapshots and Task1 evaluation. Resolve uniqueness races by re-reading after a fresh
  transaction, never mutating an existing record or joining the ingestion transaction.
- [x] Upgrade/downgrade/upgrade only the dedicated test DB:0008→0009→0008→0009. Assert a single
  head and exact unchanged6A fixtures after the round trip (no decision data on downgrade fixture).
- [x] Run focused tests GREEN, full API/PostgreSQL suite and strict typing.
- [x] Commit `feat(decision): persist idempotent evidence-linked evaluations`.

### Task 4: Dedicated CLI, documentation and handoff

**Files:** create `decision/cli.py`, `tests/decision/test_cli.py`,
`tools/launcher/src/aegisx_launcher/decision.py`, `tools/launcher/tests/test_decision.py`;
modify launcher `cli.py`, CLI manual, progress/map; create `docs/decision-policy.md`.

**Interfaces:** `decision.cli.main(argv: Sequence[str] | None = None) -> int`;
`run_decision(root: Path, env_file: Path, argv: Sequence[str]) -> int` uses fixed isolated API
interpreter/module, inherited streams, no shell, stack startup, dependency sync or sudo.

- [x] Tests run actual argparse/service boundaries for
  `aegisx decision evaluate INCIDENT_UUID --policy HUMAN_REVIEW_ONLY --policy-version 1 [--json]`
  and `aegisx decision show DECISION_UUID [--json]`. Invalid IDs, unavailable DB/role, unknown
  record/policy and bounded engine errors have sanitized non-success results.
- [x] Pin evaluate explicitly writes/reuses one audit row; show uses a read-only transaction.
  Existing operator commands stay read-only. JSON includes version, outcome, reason codes,
  evidence links, policy/input identity and execution_supported=false; text separates facts,
  assessment, heuristic risk/confidence and recommended human review.
- [x] Test terminal control-character sanitization and refusal of approve/execute/action arguments;
  no successful-execution wording or fake approval prompt. Reject effective UID0 / mismatched
  real/effective UID for the new local CLI, consistent with ordinary-user service assumptions.

  ```python
  assert document["execution_supported"] is False
  assert "\x1b" not in rendered_text
  assert unsupported_action_exit_code != 0
  ```
- [x] Run tests RED, implement the fixed dispatcher and dedicated CLI, then focused tests GREEN.
- [x] Update the manual with commands, evaluation-write versus inspection-read distinction,
  no executor/approval claim and expected0-production-Incident behavior. No fabricated case in
  daily DB merely to demonstrate a recommendation; use a disposable test fixture.
- [x] Run full API with dedicated PostgreSQL, agent and launcher suites, Ruff check/format and
  strict mypy for all affected packages, Alembic current/heads, Compose, foundation and scoped
  Git whitespace/status. Record exact passed/skipped/native-not-run results.
- [x] Request whole-branch read-only review. Fix material findings through RED→GREEN before
  integration. Stop on any required6A/security-boundary redesign; do not implement an executor.
- [x] Commit `feat(cli): expose audited decision evaluation and inspection`; stop for review.

## Handoff and completion boundary

Spec and plan self-review: pure policy, bounded consistent input, immutable audit/idempotency,
failure separation, CLI authority separation and required tests each map to Tasks1–4. Named
interfaces above are the cross-task contract; unresolved approval mechanics are intentionally
not part of any implementation task. No approval/policy editor/response HTTP endpoint is added.

Use a separate feature worktree from verified main, preserve unrelated dirty user documents,
and use the previously requested task-by-task fresh implementer/reviewer workflow if retained.
Implementation begins only after this plan is reviewed. A completed Decision foundation is
still not endpoint protection; actual local approval and one guarded executor are separate gates.
