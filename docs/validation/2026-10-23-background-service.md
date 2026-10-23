# Background service verification — 2026-10-23

Scope: prepared ordinary-user systemd lifecycle, installer consent and CLI; no
engine, agent telemetry semantics, database schema or response execution changes.

## Automated checks

- API: `AEGISX_TEST_POSTGRES_URL=... uv run --project apps/api pytest apps/api/tests -q`
  passed247, including PostgreSQL tests on an isolated PostgreSQL17 tmpfs container,
  loopback55441. No production database was used.
- Agent: `uv run --project apps/agent pytest apps/agent/tests -q` passed218.
- Launcher suite passed156 after review and actual rollout repairs.
- API/agent/launcher Ruff format/check passed; strict mypy must run from each
  package directory to load its project-specific third-party import overrides.
  API59, agent29 and launcher12 source files passed.
- Alembic upgrade/current/heads:0007_realtime_process_identity; Docker and Podman
  Compose config and repository foundation checks passed.
- Existing main constraint-name drift means Alembic `check` is not a clean-schema
  claim. This branch adds no migration and does not repair that separate debt.

## Real isolated systemd acceptance

Transient user unit `aegisx-background-acceptance-20261023.service` ran the prepared
worker from this feature checkout. Separate Compose project
`aegisx-bg-smoke-20261023`, database `aegisx_bg_smoke`, port55442 and private state
`/tmp/aegisx-bg-smoke.t8ZWCB` isolated it from normal storage. Realtime was explicitly
off for this lifecycle test only; normal consent/helper/config were unchanged.

Initial acceptance exposed the agent module entrypoint not invoking `main()`.
The regression expectation failed first; prepared argv now calls the fixed
`aegisx_agent.cli.main` entrypoint through its own isolated interpreter. Actual
agent `--help` and real subsequent capture/delivery verified invocation.

After repair, MainPID69194 stayed active with NRestarts0; `/health/ready` returned
ready and the agent delivered accepted Events. Explicit systemctl restart changed
MainPID to70105 and collection recovered. Explicit stop returned inactive,
MainPID0, ExecMainStatus0. Uvicorn logged graceful shutdown, port8000 was free,
and the separately owned PostgreSQL container exited0 without deleting its volume.

This is NOT an observed reboot/logout test, permanent service installation proof,
or new eBPF/security-efficacy benchmark. Those claims must remain separate.

## Review repairs

One fresh whole-branch reviewer found two Important issues and one documentation
issue; all addressed in one repair pass. Startup interruption tests cover a proven
new database, a pre-existing database, and unknown prior status. A real Compose
startup followed by an injected interruption returned130 and stopped the newly
owned detached container. No application children were launched for that test.
Installer fixtures now resolve the actual uv tool directory, including a custom
directory with spaces outside PATH. Realtime consent instructions stop the worker
before taking its safety lock. No second review loop or scope expansion.

## Installed rollout finding

Main installation enabled the owned unit and verified Linger=yes, but operational
validation caught Docker becoming available where earlier normal runs used Podman.
That selected a different database and the unchanged agent token received401.
The service was stopped rather than resetting credentials or deleting evidence.
Read-only comparison confirmed the existing token digest matches the Podman DB;
that DB retained23devices and94232Events before restart. No token/digest was printed.

Provider selection now also reads a single explicit checkout `.env` setting so
it survives the loss of the interactive shell environment at boot. Explicit/shell
override retains precedence, invalid/duplicate file values fail closed, and pinned
provider failure never falls back to another DB. Seven regression cases added;
launcher156passed. One legacy dispatch test now explicitly simulates no installed
unit rather than inspecting the real host's newly installed service.

Real installed `status --json` then reported Enhanced realtime healthy, lost0,
last delivery succeeded and1recent/23enrolled devices; local-verify passed72254
Events. Existing helper consent and CAP_BPF,CAP_PERFMON remained intact.
The earlier failed attempts triggered the intended3starts/300seconds limit during
an explicit restart; after diagnosis the exact unit was reset-failed and started.
Legacy project CLI tests now use private temporary state so a real active worker's
lock cannot make fake-runtime tests fail. Actual reboot/logout remains untested.
