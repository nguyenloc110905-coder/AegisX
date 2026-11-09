# Readable Detection Output Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Make existing detection evidence understandable without changing facts or scores.

**Architecture:** Pure presentation functions consume the existing bounded projections.
The JSON branch bypasses the renderer completely. No database or detection changes.

**Tech Stack:** Python 3.12, existing pytest/Ruff/strict mypy.

**Spec:** `docs/superpowers/specs/2026-11-09-readable-detection-output-design.md`

## Global Constraints

- Preserve every `--json` contract, query, score, policy, schema and exit code.
- Render projected data only, sanitize terminal controls, and never infer safety.
- Do not change source outside operator presentation/CLI, their tests and scoped docs.
- No host activation, merge, push, sudo, new dependency or native capture claim.

## Review Focus

- Unknown rules must not inherit a known rule's explanation or action.
- Unknown/unhealthy runtime and empty results must not become a clean bill of health.
- Hostile projected strings must not emit terminal controls in text mode.
- Contribution values must not be called probability or aggregate risk.
- Pagination and exact diagnostic evidence links must remain usable.

### Task 1: Readable status and detection presentation

**Files:**
- Create: `apps/api/src/aegisx_api/operator/presentation.py`
- Modify: `apps/api/src/aegisx_api/operator/cli.py`
- Create: `apps/api/tests/operator/test_presentation.py`
- Modify: `apps/api/tests/operator/test_cli.py`
- Modify: `docs/aegisx-cli-manual.md`, `docs/progress.md`

**Interfaces:**
- Consumes: existing `dict[str, Any]` projection documents passed to `_emit`.
- Produces: `render_operator_document(document: dict[str, Any]) -> str | None`;
  returns text for status/watch, detection lists and show-detection, otherwise None.
- CLI calls it only after the unchanged JSON branch, prints the result if present,
  and otherwise preserves existing rendering. Sanitization belongs in the renderer.

- [x] Write tests first, covering the spec's positive, unknown, missing, paginated,
  hostile-string and no-safety-claim cases; add real subprocess text/JSON regression.
- [x] Run focused tests and record expected RED before implementation.
- [x] Implement the pure renderer and minimal CLI hook, with bounded prose and no
  extra data access. Keep diagnostics copyable and label contribution accurately.
- [x] Run focused tests, then the complete API suite with inherited database env
  unset; record PostgreSQL/native skips rather than claiming integration acceptance.
- [x] Run Ruff check/format and strict mypy from `apps/api`, plus whitespace checks.
- [x] Update scoped docs with actual results and limitations; commit only this task's
  files and report exact commands, RED/GREEN, commit and concerns.
