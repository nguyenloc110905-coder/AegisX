# AegisX API

The package provides the read-only `aegisx-operator` query entrypoint, exposed by
`aegisx status|devices|events|detections|candidates|incidents|show|watch`. It has no
Textual/TUI dependency. See `docs/aegisx-cli-manual.md` for filtering and evidence navigation.

The API owns device registration, validated telemetry ingestion, persistence, deterministic detection, correlation, and Incident foundation services. It has no AI integration or response-execution authority.

It does not collect host telemetry or render the user interface. Milestone 1 currently implements liveness/readiness and Linux device registration. Run it with `~/.local/bin/uv run uvicorn aegisx_api.main:app --reload` after applying Alembic migrations.
