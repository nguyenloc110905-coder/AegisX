# Zero-link exec detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver an evidence-linked, low-severity zero-link executed-file rule and a reproducible VM handoff.

**Architecture:** Extend the existing pure rule registry. Require strict v2 kernel evidence, reuse ingestion persistence and replay behavior; do not change correlation or Incident semantics.

**Tech Stack:** Python3.12, Pydantic, SQLAlchemy, pytest, PostgreSQL.

**Spec:** `docs/superpowers/specs/2026-11-03-exec-unlinked-detection-design.md`

## Global Constraints

- Rule ID EXEC_ZERO_LINK_FILE, category execution, severity low, contribution10.
- v2 available regular final_bprm_file, kernel_inode_superblock, link_count exactly0.
- Reject coercions; require complete kernel identity; no v1/backfill/rescore.
- No new privilege, collector, migration, correlation/Incident policy or response.
- Native VM proof is separate from synthetic fixtures and remains pending until executed.

## Review Focus

- Scalar False/0 and string/integer confusion must not create a match.
- A benign anonymous or unlinked executable stays low, not confirmed malware.
- Different exec paths cannot replace kernel-file evidence.
- Replay does not overwrite original evidence or add another Detection.
- Unknown capture is not absence of suspicious behavior or a native test pass.

### Task 1: Pure rule and HTTP persistence

**Files:** create `apps/api/src/aegisx_api/detection/rules/exec_file.py`,
`apps/api/tests/detection/test_exec_file.py`; modify `detection/defaults.py` and
`tests/integration/test_postgres_provenance.py` under `apps/api`.

**Interfaces:** `ZeroLinkFileExecutionRule.evaluate(event: Event) -> RuleMatch | None`;
existing `create_default_engine().evaluate(event)` produces linked DetectionResults.

- [x] Write a default-engine positive test asserting ID/low/10/exact Event reference;
  run `uv run --project apps/api pytest apps/api/tests/detection/test_exec_file.py -q`.
  Expected: failing assertion because the new result is absent.
- [x] Add source/type/identity/v1/state/link/type/coercion/benign/path-independent cases.
- [x] Implement and register the minimal pure rule; rerun the above command.
  Expected: all pass.
- [x] Add HTTP/database positive+linked control+same-UUID changed replay assertions,
  verify failure before implementation, then run the complete API suite with
  `AEGISX_TEST_POSTGRES_URL` pointing only to a dedicated test database.
  Expected: all pass; private native report may be explicitly skipped.
- [x] Commit `feat(detection): recognize zero-link executed file evidence`.

### Task 2: VM handoff and verification

**Files:** create `docs/validation/2026-11-03-zero-link-exec.md`; modify
`docs/aegisx-cli-manual.md`, `docs/progress.md`, `docs/implementation-map.md`.

**Interfaces:** actual CLI Event/Detection inspection; Task1 stable rule ID and
scope. No automation of guest privilege or insecure SSH setup.

- [x] Document exact linked/unlinked harmless fixture, expected raw data and rule,
  explicit provenance prerequisite, cleanup and inconclusive/missing evidence.
- [x] Run full API/PostgreSQL tests, agent tests, launcher tests, Ruff format/check,
  strict mypy and whitespace checks. Expected: green, declared native skips retained.
- [x] Request one fresh whole-branch review; fix material findings through TDD.
- [x] Record exact commands/results and native-pending status; commit
  `docs: hand off zero-link detection for isolated VM validation`.

## Scope after this plan

Code/review/automated verification complete at42b07b5. At the November3 checkpoint native VM
acceptance, integration and publication remained pending; checked tasks did not imply them.
Update November6: native controls from November4 and stored-evidence readback are recorded in
[the integration report](../../validation/2026-11-06-zero-link-integration.md). Remote publication
and broad malware/distro/throughput certification are not implied.

Follow `docs/detection-v1-roadmap.md`; do not mark behavior sequences, Persistence,
authentication, Incident promotion or response complete from this small rule.
