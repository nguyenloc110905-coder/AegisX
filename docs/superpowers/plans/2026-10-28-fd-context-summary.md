# FD Context Summary Implementation Plan

> For agentic workers: use superpowers:executing-plans, inline TDD, one final review.

Goal: read-only FD context summary retaining every source Detection/Event.
Architecture: focused operator module streams bounded projection, existing query
facade delegates; existing CLI handles lifecycle-free invocation. No collector change.
Tech Stack: Python3.12, SQLAlchemy2 async, PostgreSQL17/SQLite, argparse.
Spec: docs/superpowers/specs/2026-10-28-fd-context-summary-design.md

## Global Constraints

Preserve rule severity/score/evidence, all current workflow/transaction semantics,
dirty main files and active daily-host service. Never attribute benign/malware from
FD syntax. Window24h default/max7days, scan max20000, groups max200, batch500.

## Review Focus

Malformed legacy evidence must remain unknown; truncated reports cannot look
complete; PID reuse/boot/device cannot collapse identities; no secret/raw JSON in
output; failed/cancelled queries must dispose engine without starting services.

### Task 1: bounded evidence summary

Files: create operator/fd_summary.py; modify operator/query.py; create
tests/operator/test_fd_summary.py. Interface: OperatorQueries.fd_summary(*,
since=None, until=None, device=None, limit=50, scan_limit=20000) -> dict[str,Any].
- [x] RED real SQLite tests call missing facade method, literal expected counts.
- [x] Implement bounded streaming/classification/identity aggregation in focused module.
- [x] Verify repeated matches, identity/UID/path/source edge cases, windows/ties/caps,
  unchanged tables and low10 benign FD matches on SQLite and real PostgreSQL.
- [x] Full API suite, Ruff/strict mypy; commit query and tests.

### Task 2: runnable CLI and handoff

Files: operator/cli.py; launcher/operator.py; CLI/delegation tests; manual,
execution-behavior.md, implementation-map.md, progress.md and validation report.
Consumes Task1 facade; produces fd-summary command with JSON/text/argument handling.
- [x] RED executable CLI empty/filled JSON/text, invalid bounds/ranges, sanitized error;
  launcher must delegate without start/sync/migrate.
- [x] Add command/parser/validation/emission and update actual CLI docs (no old TUI).
- [x] Run full API/PostgreSQL, agent, launcher, Rust, Ruff/type/format, Alembic/Compose.
- [x] Live read-only smoke and count/scope report, no actual malware or privilege change.
- [x] Commit, final fresh review; one verified fix pass if needed; publish/merge only
  after verification under user's existing continuous handoff authorization.
