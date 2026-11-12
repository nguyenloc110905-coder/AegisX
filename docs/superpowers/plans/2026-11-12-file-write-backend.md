# File-write backend implementation plan

**Goal:** Add a dormant bounded backend for successful synchronous VFS writes.
**Spec:** docs/superpowers/specs/2026-11-12-file-write-backend-design.md
**Architecture:** CO-RE fexit object, strict Rust record decoder and optional
library collector. Not registered in helper protocol/agent/runtime.

## Task 1: Backend and its contract tests — complete for dormant scope

- Write failing `components/ebpf-helper/tests/file_writes.rs` tests for 80-byte
  ABI, returned-byte semantics, identity/time/type/version validation, exact byte
  decode, wrong-length records and rejection of invalid scope before BPF load.
- Add `src/file_writes.rs`, export it in lib.rs; implement strict validation and
  bounded collector. Invalid scopes return InvalidScope, not a load error.
- Add `bpf/file_writes.{h,bpf.c}` and build.rs compilation. All scalar reads are
  checked; exact scope, positive completed bytes and regular files only.
- Run whole helper tests, cargo fmt/clippy and existing oracle suite. Review for
  fail-open filtering, padding/ABI mismatch, unbounded queues and false coverage.
- Update progress and commit only this slice. Preserve untracked research files.

## Execution / review record

Baseline helper suite green. RED: three record/scope assertion failures before
implementation; additional scope acceptance test RED then GREEN. Reviewer's
device-range finding reproduced RED and fixed GREEN. Final full helper suite:
50 passed, one existing native case ignored; seven new contract tests included.
Cargo fmt and all-target Clippy `-D warnings` pass; oracle suite 3/3 pass.
Independent source review: no Critical/Important finding in this bounded scope.
The remaining test-coverage Minor is deferred to native acceptance: no execution
of BPF filtering/admission or callback/fatal/load behavior is claimed here.

Ruling: keep this backend unregistered until native acceptance. This preserves
the approved evidence/security boundary; cost is no user-visible file detection
yet. Declined-to-judge native attach/attribution, concurrency/loss/teardown and
filesystem identity/durability are future gates, not waived requirements.

## Review focus / explicit remaining gates

No PID-only enrollment; no loaded host program; no production event; no durable
file identity assumption; no writes-through-mmap coverage. Native verifier and
loss/limit behavior under load cannot be established by decoder tests.
