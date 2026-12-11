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

## GitHub CI/CD

The reusable `.github/workflows/ci.yml` workflow runs for every branch push, pull request,
manual dispatch, and tagged release verification. It has read-only repository permission and
does not use `pull_request_target`. Its required gates are:

- `Foundation and repository policy`: repository foundation, whitespace, Compose resolution,
  and all pre-commit hooks.
- `Python static checks (api|agent|launcher)`: locked dependency sync, Ruff, and strict mypy.
- `Python tests (agent|launcher)`: component test suites.
- `API tests with dedicated PostgreSQL`: the complete API suite with PostgreSQL 17 and the
  isolated `aegisx_ci_test` database selected only through `AEGISX_TEST_POSTGRES_URL`.
- `Rust eBPF helper`: rustfmt, Clippy with warnings denied, tests, and a locked release build.

Configure the default branch ruleset to require a pull request and every check above before
merge. Also require the branch to be up to date before merging. The workflow deliberately leaves
native privileged probes at their existing skip/ignore boundary; GitHub-hosted CI is not evidence
that host-level fanotify, eBPF capability installation, or live response has run successfully.

Dependabot checks pinned GitHub Actions weekly. Third-party actions in both workflows are pinned
to full commit SHAs; review Dependabot pull requests before merging them.

### Creating a GitHub Release

Before tagging, set the same `X.Y.Z` version in:

- `apps/api/pyproject.toml`
- `apps/agent/pyproject.toml`
- `tools/launcher/pyproject.toml`
- `components/ebpf-helper/Cargo.toml`

Verify the release contract locally:

```bash
python scripts/verify_release_version.py vX.Y.Z
uv run --project tools/launcher pytest scripts/tests/test_github_automation.py -q
```

After the version change is reviewed and merged into the intended release commit, create and push
an annotated tag:

```bash
git tag -a vX.Y.Z -m "AegisX vX.Y.Z"
git push origin vX.Y.Z
```

`.github/workflows/release.yml` first calls the reusable CI workflow. Only after it passes does the
pipeline build three wheels and `aegisx-ebpf-helper-X.Y.Z-x86_64-unknown-linux-gnu.tar.gz`, verify
their checksums, and upload them to a GitHub Release with generated notes. The build jobs are
read-only; only the final publish job receives `contents: write`. A malformed tag or any package
version mismatch stops the workflow before assets are uploaded. This is artifact delivery, not an
automatic deployment to a running server or Linux endpoint.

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
