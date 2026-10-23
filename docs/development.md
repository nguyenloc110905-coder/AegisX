# Development

## Environment

Copy `.env.example` to `.env` and change development credentials when necessary. Never commit `.env`. Toolchain targets are Python 3.12, Node.js 22, PostgreSQL 17, `uv`, and pnpm 10.

## One-command launcher

Install the repository-local launcher once, then run the stack from any directory:

```bash
./scripts/install-aegisx
aegisx
```

Default/explicit `aegisx run` requests background startup after service installation.
Use `aegisx logs --follow`, `service-status`, `restart` and `stop` for lifecycle.
For opt-out development, install with `--no-service` and run `aegisx run --foreground`;
Ctrl+C then cleans up launcher-owned processes. `--no-ui` is a deprecated no-op. Use
`aegisx status`, `devices`, `events`, `detections`, `candidates`,
`incidents`, `show` or `watch`. Reads use the prepared API interpreter without stack
startup/migrations/sudo. `AEGISX_DEVICE_STALE_AFTER_SECONDS` still defaults to90;
enrollment is not proof of recent telemetry. Watch samples bounded summaries, not
all events. See the CLI manual for paging, JSON, warnings and exit codes.

Installation synchronizes API/agent environments; boot never runs dependency installation.
The prepared worker validates Compose, starts PostgreSQL, applies migrations, starts FastAPI,
waits for readiness and starts the ordinary-user host agent. Docker/Podman fallback is retained.
Boot operation requires verified linger and accessible source/home; service state is not health.
No named database volume is deleted. See the manual for consent and administrator prerequisites.

```bash
aegisx doctor
aegisx stop
AEGISX_COMPOSE_COMMAND='podman compose' aegisx
```

Storage inspection and safe retention preview are available without starting the console:

```bash
aegisx data-status
aegisx prune --dry-run
```

Applying the displayed policy is destructive and requires `aegisx prune --apply --yes`. Review the
dry-run first. Candidate/Incident evidence is protected. Full usage, storage locations, and recovery
warnings are in [the CLI manual](aegisx-cli-manual.md).

The default agent sends process/network lifecycle transitions plus system status. High-volume
per-process resource and network snapshot observations are opt-in:

```bash
AEGISX_EMIT_PROCESS_RESOURCE_USAGE=true
AEGISX_EMIT_NETWORK_SNAPSHOT_OBSERVATIONS=true
```

The collectors still maintain complete private baselines when these outputs are disabled.

The agent intentionally runs on the host. Running it in the Compose network namespace would collect the container's process/network view instead of the monitored development host.

## Repository checks

```bash
make check
```

For rootless Podman:

```bash
systemctl --user start podman.socket
make CONTAINER_COMPOSE='podman compose' check
```

## Database lifecycle

```bash
make db-up
make db-logs
make db-down
```

These commands preserve the named PostgreSQL volume. Removing volumes is intentionally not part of a normal Make target.

To explicitly discard the local Compose PostgreSQL volume in development:

```bash
aegisx dev-reset --yes
```

The launcher refuses this command without `--yes`, outside `AEGISX_ENV=development`, or while
another launcher owns the runtime lock. This removes PostgreSQL evidence only. Agent identity,
credentials, outbox, and quarantine under `AEGISX_AGENT_STATE_DIR` are preserved. Do not use this
command as part of normal testing or shutdown.

## Milestone discipline

Inspect the repository, plan the bounded milestone, implement test-first where behavior is introduced, run required lint/type/test/build checks, fix root causes, update documentation, and record exact evidence in `docs/progress.md`. Do not mark a milestone complete while a required check is failing.
