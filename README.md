# AegisX

AegisX is an evidence-first Linux endpoint and network security monitoring project. It collects truthful telemetry, applies deterministic detection and correlation, and preserves evidence in explainable Incidents. It is built for authorized Linux labs and is not an antivirus, full SIEM, commercial EDR replacement, or guaranteed malware detector.

## Evidence-first flow

```text
Linux polling/eBPF -> local evidence journal -> Event -> Detection -> CorrelationCandidate -> Incident
```

A single weak signal is not treated as proof of malware. Events, Detections, CorrelationCandidates, Incident workflow, disposition, and response decisions remain separate concepts. A reversible, opt-in process-freeze response exists but is dry-run by default and is never auto-armed; AegisX does not automatically block or remediate a host.

## Repository layout

```text
apps/api/       FastAPI backend (starts in Milestone 1)
apps/agent/     Linux endpoint agent (starts in Milestone 2)
apps/web/       Reserved; no web application is implemented
packages/shared/ Versioned shared contracts
infrastructure/ Local infrastructure configuration
docs/           Architecture, security, and development documentation
scripts/        Repository checks and later safe validation helpers
```

## Current implementation

Milestones through 6A plus the realtime process-telemetry foundation are implemented:
PostgreSQL-backed typed ingestion, a durable endpoint journal, Linux system/network polling,
consent-driven eBPF process lifecycle capture with in-kernel argv captured at `sched_process_exec`,
deterministic Detection rules, lineage-based attack-sequence correlation, static pre-execution
file scanning (`aegisx scan`) with an on-access fanotify watcher (`aegisx scan-watch`, root) that
scans files the moment they finish writing anywhere on a mount — notify-only by default, with an
opt-in `--block` mode that denies opening a file that scans dangerous (fail-open) — a reversible
process-freeze response (dry-run by default, opt-in, never auto-armed), and Incident
persistence/promotion infrastructure. No production Incident
promotion policy exists for the current low-confidence listener candidate.

See [progress](docs/progress.md) for verification evidence and known limitations.

## AegisX Protect (always-on guard)

Two commands, or the "AegisX — Bật/Tắt bảo vệ" entry in the application menu:

```bash
aegisx on    # protect now and at every login (no sudo)
aegisx off
```

When on, an unusual download (score ≥ 60) is **held** at once and you are asked to keep
or delete it (to the Trash). A critical program (≥ 90, e.g. a reverse shell) is **paused**
first and you are asked to release or end it. Anything else unusual only asks: pause,
end, or ignore. Every alert opens a details window explaining in Vietnamese what the file
or program does and why it is worrying. `aegisx try` shows the alerts with harmless fake
threats. See [docs/protect.md](docs/protect.md) for the design, evidence and limits.

## Prerequisites

- Fedora/Linux or a comparable Linux environment
- Git, `uv`, and Python 3.12
- Docker Engine with Compose, or rootless Podman plus a Compose provider

Enhanced realtime additionally needs Linux kernel 5.8+, readable kernel BTF, little-endian
`x86_64`/`aarch64`, and `setcap`/`getcap`. Building from this source checkout needs Rust, Clang,
`bpftool`, and libbpf development dependencies. Standard polling does not need these privileges.

## One-command local run

```bash
./scripts/install-aegisx
aegisx
```

The installer asks for consent to persistent monitoring, prepares dependencies, and enables an ordinary-user systemd service. Boot-before-login requires verified account linger; if authorization is denied, follow the displayed fixed `loginctl` instruction and retry. No application Python runs as root. An accessible checkout/home and working container provider are required at boot.

`aegisx run` requests background startup; use `aegisx logs --follow` for logs,
`aegisx service-status` for unit state, and `aegisx status` for collector health.
Use `./scripts/install-aegisx --no-service` to opt out, then `aegisx run --foreground`
for diagnostic operation with Ctrl+C cleanup. There is no TUI/web/app.

Useful commands:

```bash
aegisx doctor
aegisx status
aegisx devices
aegisx detections --severity medium --limit 20
aegisx incidents --status OPEN
aegisx events --event-type process.exec_observed --limit 20 --json
aegisx scan ./suspicious-file            # static pre-execution scan (no sudo)
sudo aegisx scan-watch                    # on-access scan of files written anywhere (root, notify-only)
aegisx watch --interval 5
aegisx data-status
aegisx prune --dry-run
aegisx local-data-status
aegisx local-verify
aegisx local-prune --dry-run
aegisx realtime-check
aegisx realtime-status
aegisx realtime-enable
aegisx realtime-disable
aegisx stop
aegisx restart
aegisx logs --follow
aegisx service-status
aegisx run --foreground
```

`--no-ui` is a deprecated no-op. Use `show detection UUID`, `show event UUID`,
`show candidate UUID` or `show incident UUID` to follow evidence. Lists are bounded,
SQL-filtered and paged; `--json` supports scripts. Read commands need the prepared API
environment and a running database but never start services, migrate or request sudo.
See the [AegisX CLI manual](docs/aegisx-cli-manual.md) before using destructive maintenance commands.

The launcher tries Docker Compose and then rootless Podman Compose. Normal run, status, journal,
and operator-query paths remain unprivileged. Only an explicitly confirmed `realtime-enable`/`disable`
operation invokes `sudo`, and only to install/remove the fixed helper with
`CAP_BPF,CAP_PERFMON`; it never grants `CAP_SYS_ADMIN` or elevates the Python agent. Normal commands
never delete the named database volume. Override provider selection when required:

```bash
AEGISX_COMPOSE_COMMAND='podman compose' aegisx
```

Development defaults bind PostgreSQL only to `127.0.0.1`. The password in `.env.example` is not suitable for shared or production environments.

## Development

`make check` validates the repository skeleton, whitespace, and resolved Compose configuration. Detailed commands and conventions are in [development documentation](docs/development.md). Each completed milestone must update [progress](docs/progress.md) with commands that were actually executed.

## Roadmap

The next work is telemetry quality, correlation quality, contextual Incident scoring, and production Linux-agent deployment. AI Investigator is no longer planned. Detection-family priorities and false-positive requirements are tracked in [the detection backlog](docs/detection-backlog.md).

## Limitations and security assumptions

- Linux/Fedora is the primary target; Windows parity is not part of the initial implementation.
- All validation must run on owned devices or explicitly authorized lab systems.
- AegisX does not automatically remediate a host. The process-freeze response is reversible,
  opt-in and dry-run by default; automatic blocking stays disabled until end-to-end detection
  recall/false-positive rates are measured and shown to be adequate.
- Host command lines and process metadata may be sensitive. The private endpoint journal has
  evidence-protecting local retention and explicit maintenance controls; selective sync and
  scheduled server retention are not implemented.
- Local Compose defaults are for development only and do not configure production TLS or credential management.
- Enhanced realtime covers process fork/exec/exit only, with argv captured in-kernel at exec
  (so short-lived processes keep their command line). System and network telemetry still poll,
  gaps are explicit, and AegisX observes but does not automatically prevent attacks.
- This remains a development source bundle, not a signed portable production endpoint package or
  portable endpoint package. Background operation uses a source-checkout-dependent systemd user service.
