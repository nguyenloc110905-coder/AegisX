# Background startup foundation

Scope approved in chat: default installation runs AegisX in the background,
including boot before login. Keep CLI-first operation, existing realtime consent,
ordinary-user Python and authoritative evidence semantics. No new kernel rights,
root Python, response, UI, rules or Persistence work.

## Chosen approach

Use a systemd **user** unit `aegisx.service`, enabled under `default.target`, plus
explicitly disclosed loginctl lingering for the installing UID. A shell `&`/nohup
cannot supervise crashes or boot; a root application service unnecessarily elevates
Python. User approval covers background/boot intent; interactive administrator
authentication remains separate and must never use passwords from chat/config.

The source checkout and prepared Python environments must be available at boot;
encrypted/unmounted home, missing systemd user bus, unsupported container runtime
or missing dependencies are reported as unsupported/not ready, never claimed healthy.
Boot has no package installation/download step. Existing Compose startup/migration
and database ownership behavior remain; rootless Podman uses the user's manager.

## Interfaces and lifecycle

- Installer defaults to background/boot installation, explains monitoring and
  account-wide linger before consent; `--no-service` opts out, `--yes` states consent
  for unattended use but does not bypass administrator authentication.
- `service-install --yes` prepares API/agent envs as ordinary user, checks imports,
  enables/rechecks linger, writes only its fixed user unit, enables/starts it.
  No sudo fallback for application execution. If policy refuses linger, report
  the exact administrative command; do not pretend boot startup was enabled.
- `run`/`start` request the installed background service; `restart`, `stop`, `logs`,
  `service-status`, `service-disable`, `service-uninstall` manage it. No unit yet:
  `run` reports installation instructions, `run --foreground` retains diagnostics.
  Legacy stop without an installed unit retains its PostgreSQL-only behavior.
- Read-only status/evidence commands never start a service. `service-status`
  distinguishes active unit/enabled/linger from collector health (`aegisx status`).
- A fixed worker runs prepared interpreters, existing migration/stack setup and
  LauncherState lock without uv sync at startup. It handles SIGTERM/Ctrl+C with
  owned-child cleanup, maps unexpected child exit (even0) to failure for restart.
- Restart on failure,10seconds delay; maximum3starts per300seconds. Unit stop
  timeout90seconds, KillMode=mixed (main graceful stop first, final cgroup cleanup).
  Logs go to journal; CLI returns after start request, not a false health claim.
- Unit UMask0077. Do NOT set NoNewPrivileges=true, empty capability bounding or
  namespace options that would prevent the separately consented file-capability
  eBPF helper. Python remains the ordinary account; helper capabilities unchanged.
  Unsupported inherited hardening must cause truthful realtime fallback/status.
- Unit contains only fixed argv/paths and PATH, not passwords/tokens or environment
  dumps. Components continue reading the selected checkout `.env` normally.
  Persist an explicit Compose provider in that `.env` when more than one runtime
  exists; shell/explicit override takes precedence, malformed/duplicate selection
  fails closed. Never silently reset agent identity to fit another runtime's DB.
- Manage only the exact current version's unit body for the same checkout and
  interpreter. Refuse symlinks, foreign/modified units and unreviewed drop-ins.
  One compatibility exception: the fixed root-controlled vendor user-service
  `10-timeout-abort.conf`, SHA25665ada61f9dc2af8c0cf87c3c71fe0eea50a664c07d451cb478238aed64f1cf41,
  only setting `TimeoutStopFailureMode=abort`. Validate non-writable root ancestors,
  regular root-owned single-link file/hash; reject any additional path or changed
  file. Unit LimitCORE=0 prevents memory dumps; TimeoutAbortSec=10 bounds this
  shutdown mode. No OS file is removed/masked/modified. Replace unit
  atomically with mode0600; fail visibly on enable/start errors. Do not delete DB,
  journal, identity, consent/helper or unrelated units. Uninstall leaves account
  linger enabled because other user services may depend on it.

## Tests and acceptance

TDD for prepared startup, SIGTERM, unexpected exits, foreign unit refusal, paths
with spaces/specifiers, missing bus/linger, no secret unit content, install opt-out,
background routing and read-only commands. Validate unit with systemd-analyze and
exercise an owned transient service against isolated PostgreSQL/journal, not the
production evidence DB. Full API/PostgreSQL, agent, launcher, Ruff/strict mypy,
Compose, migration head and whitespace checks; known Alembic name drift remains
separate. No reboot or logout without a new explicit user request: enabled unit
plus linger is configured-boot evidence, NOT an observed reboot test.
