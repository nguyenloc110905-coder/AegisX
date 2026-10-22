# Persistence systemd compatibility implementation plan

> **For agentic workers:** Use superpowers:executing-plans inline, with TDD and one final review. User requests continuous execution; no routine reapproval of this plan.

**Goal:** Remove the approved compatibility blocker without relaxing sandbox evidence.
**Architecture:** Fixed strict/reviewed-override policies, typed native evidence,
matching Python validation and unchanged collector transport. Continue the existing
acquisition plan after this prerequisite; no Fedora-only collector architecture.
**Tech Stack:** Rust/libc/libsystemd, Python stdlib, pytest, cargo.
**Spec:** `docs/superpowers/specs/2026-10-22-persistence-systemd-compatibility-design.md`.

## Global Constraints

- Exactly the two spec policies; unknown overrides refuse. Never edit distro files.
- Collector protocol/control framing remain v1; acquisition report/profile become 2.
- Collector 2/5/8-second and verifier 12-second bounds unchanged.
- Python remains unprivileged; no stored passwords, privilege expansion or blanket sudo.
- No full acceptance digest until the original gate passes. No original Tasks 3–6 yet.

## Review Focus

1. Same named policy with changed bytes must reject, including replacements at FINISH.
2. Effective abort behavior must still use SIGKILL and bounded abort timeout.
3. Dumpable state may reset on credential changes; recheck before sensitive reads.
4. Report downgrade/type confusion must not authorize an override.
5. Missing installed acceptance must never print ready or enable boot activation.

## Task 1 — Non-dumpable native processes

Files: `src/{dumpability,lib,runtime,sandbox,syscall_filter,supervisor}.rs`,
`src/verification/{mod,filter}.rs` in `components/persistence-helper`.
Interface: `disable_core_dumps()->Result<(),()>`, `require_non_dumpable()->Result<(),()>`.
- [ ] Add disposable owned-process tests: inherited zero across fork; getter after
  filter succeeds; reenable denied; safe owned abort has no core flag. Observe RED.
- [ ] Guard both entrypoints and post-drop scanner/supervisor. Allow only getter
  in scanner/verifier filters; never setter after confinement.
- [ ] Run full native tests, fmt and Clippy. Expected exit 0. Commit separately.

## Task 2 — Fixed unit policy and evidence

Files: native `verification/{unit_policy,manager,mod}.rs`; launcher
`persistence_{verification,installer}.py`, dedicated policy decoder and tests.
Interfaces: pinned `UnitPolicy` (selection/check/recheck/report), typed
`EffectiveService`; Python validates report version/profile 2 and exact unit_policy.
- [ ] RED: strict/exact-override acceptance; extra/duplicate/changed/unsafe file
  rejection, wrong typed properties, replacements, old report rejection.
- [ ] Pin only literal reviewed path; validate metadata/hash before/after and at
  FINISH. Read exact effective properties from authenticated manager; recheck live.
- [ ] Update unit termination settings and native/Python report schema together.
- [ ] Full native + launcher suites, Ruff, strict mypy, whitespace; expected exit 0.
- [ ] One fresh review, fix important findings with regression tests; commit.

## Task 3 — Resume integration and installed gate

Continue Tasks 2–4 of `2026-10-20-persistence-verifier-acquisition.md`, using profile 2.
Receipt v2 and real acceptance remain prerequisites to enable. Scoped host consent
is now recorded; if sudo needs a terminal, ask user to authenticate locally rather
than use historical passwords. Run full repository verification before usable claim.
Record remaining minor issues in backlog, not as new acceptance gates.
