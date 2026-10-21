# Persistence Native Verifier Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connect bounded native inspection of the installed root collector to the existing consented installer and full Task 2 acceptance gate.

**Architecture:** A fixed root-owned one-shot verifier acquires independently selected kernel evidence. An ordinary-user coordinator holds the existing collector connection, validates the private report and drives complete acceptance. The collector protocol and normal agent privileges do not change.

**Tech Stack:** Existing Rust/libc/serde/SHA-256, native libsystemd ABI, Python/pytest/Ruff/strict mypy, existing installer and process validator.

**Spec:** `docs/superpowers/specs/2026-10-20-persistence-verifier-acquisition-design.md`, direction/written specification approved by the user's 2026-10-20 go-ahead. Execution approved by the user's 2026-10-21 go-ahead. The native acquisition checkpoint does not complete the full installed acceptance gate.

## Global Constraints

- Fixed executable `/usr/libexec/aegisx/aegisx-persistence-verify`; no caller PID, path, command or unit selectors.
- Agent/API/console remain unprivileged. No root checkout Python, setuid, file capabilities, passwordless sudo or stored/supplied password.
- Verifier startup drops to exactly DAC_READ_SEARCH and SYS_PTRACE in effective/permitted/bounding sets; SETPCAP is startup-only. Inheritable/ambient empty, NoNewPrivs required.
- Default-deny verifier filter before coordinator input; no ptrace, process memory access, exec/fork, target signals, filesystem mutation, namespace entry, mount, BPF or external networking.
- Session deadline 12 seconds from native entry; memory 128 MiB; controls 4 KiB, metadata 64 KiB, mount inventories 1 MiB, output 4 MiB; excess refuses, never truncates.
- Collector request-read 2 seconds, scan 5 seconds, service 8 seconds remain unchanged. Do not add a collector pause/command to accommodate slow inspection.
- Kernel/system-manager evidence selects a single fresh owned invocation; pin live identities through final checks. No PID-only lookup or first-candidate selection.
- Native acquisition alone is not full acceptance. No placeholder report digest; no Tasks 3–6 from the original Persistence plan before its full sandbox gate passes.
- Receipt v2 includes verifier hash/profile and requires new explicit consent; preserve old evidence, rate state and eBPF installation.
- Separate real-host installation/testing consent is required. Do not install dependencies or privileged artifacts during documentation review.

## Review Focus

1. Global distro service overrides must cause a named unsupported-host result, not silent removal (Task 1).
2. A target exits between acquisition and FINISH: use pinned lifetime evidence, not a reused PID (Tasks 1–2).
3. Slow or saturated hosts miss the request-read deadline: reject without extending budgets (Tasks 1–2).
4. Coordinator/verifier interruption after privileged startup must retain recovery state, not race rollback (Tasks 2–3).
5. Native library/loader resolution or partial v1 upgrades must not launch an untrusted artifact or strand the old release (Tasks 1 and 3).

## Task 1 — Complete native acquisition session

**Files:** Create `components/persistence-helper/src/bin/aegisx-persistence-verify.rs`, `src/verification/{mod.rs,manager.rs,process.rs,session.rs,filter.rs}` and `tests/verifier_entrypoint.rs` under that crate; modify its `src/lib.rs` and `Cargo.toml` only if explicit binary/build metadata is needed.

**Interfaces:**
- `verification::run() -> !`: fixed no-argument production entrypoint.
- `manager::select_fresh(initial: &UnitInventory) -> Result<SelectedInvocation, VerifyError>`: native read-only system-manager queries, fixed unit names/paths, 256-record/1-MiB enumeration bound.
- `process::capture(selected: &SelectedInvocation) -> Result<PinnedEvidence, VerifyError>`: two samples per role, pinned executable/process/namespace identities, FD/mount/root-view metadata and fixed admission identity.
- `session::serve() -> Result<(), VerifyError>`: READY/OBSERVE/FINISH private framing; produce a versioned `AcquisitionReport`, never the installer's full-proof digest.
- `PinnedEvidence` owns pidfds and metadata/namespace pins until final verification; report data has the same process-sample field meanings as existing `KernelSample`/`ProcessEvidence`.

- [ ] Write entrypoint refusal, actual pipe/deadline and codec tests before code. Example: ordinary UID invocation with zero args or an arbitrary PID/path returns exit 2, empty stdout, no host side effects. Duplicate/wrong nonce, out-of-order control, bound+1 and EOF must never produce a successful report.
- [ ] Run `cargo test --manifest-path components/persistence-helper/Cargo.toml`; observe the new binary/session tests fail before implementation. Existing tests must remain green when the feature is added.
- [ ] Implement the fixed entrypoint, capability reduction, memory bound, kernel self-timer, default-deny filter and strict finite-state session. Tests for forbidden operations use disposable owned native fixture processes; no production environment variable or alternate-root switch.
- [ ] Write selection tests for zero/multiple/stale invocations, foreign fragments, global drop-ins, malformed manager replies and replaced executable; write real procfs fixture tests for PID exit/reuse, wrong cgroup, denied/oversized reads, changed namespaces and retained pins. Watch these fail before implementing selection/acquisition.
- [ ] Bind the existing runtime `libsystemd.so.0` ABI directly for manager queries, without subprocesses or a new downloaded runtime. Require root-controlled loader/runtime closure at installation; do not execute a checkout artifact as root. The host currently lacks `libsystemd.pc`; do not assume development package metadata is present or install it silently.
- [ ] Implement trusted manager selection and bounded kernel acquisition. Initial baseline inventory precedes READY. Observe within the existing collector read budget; both live samples precede the client request. FINISH handles expected exits using retained pidfds and InvocationID, not post-exit live metadata reads.
- [ ] Add inherited-signal-mask, blocked input/output, exact-limit/limit+1, wrong procfs/nsfs, unexpected target FD, unexpected verifier inherited FD and filter-bypass tests. Rootless namespace fixtures are explicitly not installed-root acceptance.
- [ ] Run native debug/release tests, `cargo fmt --manifest-path components/persistence-helper/Cargo.toml --check` and `cargo clippy --manifest-path components/persistence-helper/Cargo.toml --all-targets -- -D warnings`; require all pass before commit `feat: add bounded native persistence verification sessions`.

## Task 2 — Ordinary-user coordinator and complete acceptance adapter

**Files:** Create `tools/launcher/src/aegisx_launcher/persistence_verification.py`, `tools/launcher/tests/test_persistence_verification.py`, `tools/launcher/tests/test_persistence_acceptance.py`, and `scripts/test-persistence-helper.sh`; modify `persistence_process_proof.py` only for shared typed decoding, preserving its existing semantics.

**Interfaces:**
- `InstalledVerifier.verify() -> VerifiedAcceptance`: orchestrates fixed trusted native invocation/private framing and existing collector connection; no root Python.
- `VerifiedAcceptance(report_sha256: str, profile_version: int)`: returned only after all required acceptance checks, not simply a native acquisition result.
- `VerificationRejected(PersistenceInstallError)` for completed rejection; `VerificationCompletionUnknown(PersistenceRecoveryError)` when privileged/process cleanup is unconfirmed.
- Pure validation maps `AcquisitionReport` to existing `validate_process_boundary(...)`, explicit filesystem/mount allowlist checks and current-release identity/freshness checks.

- [ ] Write tests where a structurally valid acquisition report or root peer alone cannot yield `VerifiedAcceptance`. Assert missing negative-probe coverage, wrong release/boot/invocation, unexpected mounted path, writable declared mount, extra FD, stale source identity and absent required check cause rejection.
- [ ] Run `uv run --project tools/launcher pytest tools/launcher/tests/test_persistence_verification.py tools/launcher/tests/test_persistence_acceptance.py -q` and observe failures before adding the coordinator/acceptance adapter.
- [ ] Implement owned native subprocess framing with bounded nonblocking I/O and explicit uncertainty handling. Prompt/authenticate sudo separately from private stdin; never use sudo -S or treat killing sudo as confirmation its descendant exited. The native self-deadline bounds its own session.
- [ ] Coordinate READY → ordinary-user collector connect → OBSERVE → live/view validation → normal request → FINISH. Keep root peer validation and request framing unchanged. Cover successful FINISH after the selected target exited and refusal if a reused numeric PID appears.
- [ ] Implement the full acceptance checklist from the approved original/amended gate: trusted executable/unit, actual capability/namespace/FD/mount view, source identity/freshness, guarded denied-operation checks, legitimate fixed-root scan, authenticated peers, persistent admission and owned lifetime. A Seccomp=2 flag or self-probe alone cannot satisfy it. If any required proof cannot be established without altering the approved architecture, stop and report rather than return a digest.
- [ ] Test real harmless pipes/sockets/processes with wrong UID, output flood, partial framing, native/coordinator interruption, no FINISH, superseded invocation and slow observation. Assert no caller-selected target is signaled and no unsafe fallback occurs.
- [ ] Make `scripts/test-persistence-helper.sh` run the fixed acceptance adapter with explicit opt-in for installed-host tests; no automatic install, unit start, sudo or configuration write by its default invocation.
- [ ] Run `uv run --project tools/launcher pytest tools/launcher/tests -q`, `uv run --project tools/launcher ruff check tools/launcher`, `uv run --project tools/launcher ruff format --check tools/launcher` and, from `tools/launcher`, `uv run mypy`; require exit 0 for each before commit `feat: coordinate installed persistence acceptance without privileged Python`.

## Task 3 — Receipt v2, transactional integration and consent commands

**Files:** Modify `tools/launcher/src/aegisx_launcher/{persistence_installer.py,persistence_transaction.py,persistence.py,cli.py}`; modify existing installer/transaction/CLI tests and add consent/upgrade cases to `test_persistence_verification.py`. Update `docs/{persistence-installer.md,aegisx-cli-manual.md}` with only relevant hunks.

**Interfaces:**
- `PersistenceLayout.files` adds the fixed verifier role, mode 0755; inspection includes both executable dependency closures.
- Version-aware receipt parsing recognizes exact v1/v2 role sets; v2 requires the verifier hash and verification-profile version. A v1 receipt is not new consent.
- Public `PersistenceManager.check()/status()/enable(confirmed, interactive)/disable(confirmed, interactive)` uses the real acceptance adapter, never a caller-selected callback on the CLI.
- `persistence-check|persistence-status|persistence-enable|persistence-disable` report actual readiness and limits; installation defaults disabled and requires explicit informed consent.

- [ ] Write RED tests for v1 coherent upgrade/disable, absent/foreign verifier, changed verifier hash, unsafe dependency, refused consent, all-file staging, failed native verifier and preserved old receipt/evidence/admission/eBPF state. Run `uv run --project tools/launcher pytest tools/launcher/tests/test_persistence_transaction.py tools/launcher/tests/test_persistence_installer.py tools/launcher/tests/test_persistence_verification.py -q` and confirm the new behavior fails before implementation.
- [ ] Implement version-aware transactions and separate verifier inspection/installation. No partial v2 adoption; verify activated hashes before native invocation, after acceptance and before committing receipt/boot activation.
- [ ] Write uncertainty tests: native timeout/interrupt or lost completion retains the lock/backups without speculative rollback. Completed rejection quiesces the exact owned service before rollback. Then implement the explicit `VerificationCompletionUnknown` transaction branch.
- [ ] Write CLI tests proving consent explains temporary collector setup rights plus verifier inspection rights, no password is accepted/stored, denial runs no privileged command, status does not rapidly trigger the 30-second admission gate, and absent/unverified deployments never print ready.
- [ ] Implement those CLI paths with existing standard polling/realtime behavior unchanged. A preparation check or typed partial proof never substitutes for installed verification.
- [ ] Repeat the full launcher/native commands from Tasks 1–2 plus `git diff --check`; commit `feat: integrate consented persistence verifier installation and recovery` only after all commands exit 0.

## Task 4 — Consented real-host proof and final verification

**Files:** Update `docs/{progress.md,implementation-map.md,persistence-installer.md,aegisx-cli-manual.md}`; create `docs/validation/2026-10-20-persistence-native-verifier.md` with actual execution date adjusted if needed. Retain private diagnostic reports outside tracked source.

- [ ] Before any host privilege/install operation, obtain separate consent describing exact installed artifacts, capability profiles and test side effects. Prior approval to write code is not installation consent. Without consent, report this gate unrun; do not mark installed acceptance complete.
- [ ] Run read-only host compatibility checks first. If SELinux, systemd overrides, procfs permissions or the unchanged request deadline prevent verification, preserve failure evidence and stop; never disable SELinux, widen rights or extend deadlines to get green.
- [ ] Run the installed helper/verifier only after trusted installation. Confirm real root metadata acquisition now succeeds, ordinary/root-client mismatch fails, real capabilities/view match, negative probes deny, lease survives reconnect and the service cleans up within its existing lifetime. Native fixture source-replacement tests and actual installed evidence must be separately labeled; do not claim one as the other.
- [ ] Use only uniquely named owned harmless systemd fixtures for permitted host changes; no existing config overwrite, cron scheduling, service execution, malware or privilege exploit. If an original required source-replacement proof cannot be completed safely with these constraints, report that unresolved gate instead of skipping it or touching host crontab.
- [ ] Verify first install, failed acceptance rollback, coherent upgrade and disable/re-enable only within the consented exact managed artifacts; retained evidence/admission/eBPF state must survive. Leave the chosen final enabled/disabled state explicit.
- [ ] Run full API/PostgreSQL integration, agent, isolated-state launcher and native debug/release test suites; Ruff format/check, strict mypy, native fmt/Clippy, Alembic current/heads and existing migration checks, Docker/Podman Compose config and foundation checks. Record commands/results, not inferred pass claims.
- [ ] Review the complete implementation branch once with a fresh reviewer. Repair Important/Critical findings in one TDD pass and rerun affected full suites; document deferred Minor findings and unresolved acceptance gates.
- [ ] Check exact staged paths/whitespace and preserve unrelated user dirt. Commit verification/docs separately; publish the bounded branch after verification, never silently merge main.

## Execution and handoff

Use inline execution, preserving the current approach, with one fresh final review.
The user approved execution on 2026-10-21. Proceed
continuously through implementation; stop only at a real design/security change,
missing host-install consent or failed mandatory acceptance requirement.

This plan covers the new verifier and the original Task 2 gate only. Do not mark
Persistence usable or start original Tasks 3–6 unless the full installed gate has
actually passed. No completion percentage or delivery date follows from unit-test
counts. If blocked, report the exact unmet check and leave a clean checkpoint.
