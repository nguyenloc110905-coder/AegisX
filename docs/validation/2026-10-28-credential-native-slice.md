# Credential native helper slice — 2026-10-28

Status: Task1 partial implementation, NOT full feature/native acceptance.
Branch: `feature/credential-change-foundation`, based on approved plan `aaecf7e`.
No main integration or host activation.

## Isolation and provenance

User authorized toolchain installation and disposable VM preparation, then installed
the disclosed Fedora packages interactively. No chat password or sudo-S was used.
Clang/bpftool/libbpf development headers/QEMU/cloud-localds were confirmed locally.

Fedora Cloud44-1.7 base image SHA256:
`28680fe5b371a5a82ebf43a31926e086a168e59949d03969c5093e7071f90b7f`.
Official signed CHECKSUM verified with the installed Fedora44 RPM key fingerprint
`36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6` in a private GPG keyring.

Private state: `~/.local/state/aegisx-lab/credential-vm-20261028`, mode0700.
Read-only base image +12GiB sparse overlay,1GiB guest RAM,2vCPU, user-owned KVM
process, no shared filesystem/production database/token. SSH is forwarded only on
127.0.0.1:22228; outbound guest networking exists for package installation. This is
not an air-gapped malware range; no malware/exploit was run. Guest kernel:
`6.19.10-300.fc44.x86_64`.

Dedicated key-authenticated guest root is used only for fixed test-fixture compilation,
candidate ownership/file capabilities and lab map-fault injection. The Python parent
is UID1000, not root; the fixed C fixture has no SUID/file capabilities.

## Implemented slice

- Separate fentry/fexit `commit_creds` object; fexit attached before fentry readiness.
- Checked CO-RE reads of the current task's installed `real_cred` scalars. Never
  dereference the entry's old credential pointer after return; never export pointers.
- Hash pending map8192, keyed by `(tgid,tid,task_start_ns)` with leader identity,
  collision poisoning rather than overwriting, return/exit cleanup;1MiB separate ring.
- Exact128byte ABI and alignment-independent userspace decode; unchanged/no-op,
  malformed/partial/time-inconsistent records are rejected.
- Explicit `AEGISX_EBPF_CREDENTIALS=1` opt-in; absent means unchanged v1. Other
  supplied values fail closed. No new helper external-command facility.
- Explicit AGXR2 session framing, credential kind8, strict new payload/coverage
  shapes, independent component counters/watermarks, one bounded shared ACK stream.
- Optional startup failure is unavailable; credential capture/loss failures are
  sticky. Internal credential counter/read errors preserve lifecycle; malformed
  record/transport errors remain whole-source failures. On counter-read error the
  last known counters are retained and coverage becomes failed, not falsely healthy.

This does not add an Event schema, Detection rule, agent journal handling, consent
receipt or CLI enablement. Do not activate this slice with the old live agent.

## Checks and measured proof

Candidate release SHA256:
`1e22c194e37eb2f001ccc9fb4cadb283a1dbde5d83907a11c55c872b368eee13`.
It was staged only at the existing fixed helper path inside the VM, root:root0755,
with exactly `cap_perfmon,cap_bpf=ep`.

- `cargo test --locked --manifest-path components/ebpf-helper/Cargo.toml`:27passed.
- `cargo fmt --manifest-path components/ebpf-helper/Cargo.toml --check`.
- `cargo clippy --locked --manifest-path components/ebpf-helper/Cargo.toml --all-targets -- -D warnings`.
- `cargo build --release --locked --manifest-path components/ebpf-helper/Cargo.toml`.
- C fixture syntax/build: `gcc -Wall -Wextra -Werror -pthread`.
- Shell syntax check and git whitespace check.
- Unchanged `scripts/test-realtime-helper.sh` in VM: fork/exec/exit identity,128process
  load, graceful/forced helper shutdown; measured CPU0.010s, RSS5420KiB, zero ring loss.
- New `scripts/test-credential-helper.sh` normal scenario: exactly the fixture's
  main-thread0→1000→0 and non-leader0→1000→0; denied-child0→1000 only. Successful
  no-op and denied gain do not manufacture credential changes. Five submitted and
  five consumed records, capture_errors0, lost0, initial namespace level0.
- After initialization, helper effective/permitted/inheritable/ambient capability
  sets are zero and NoNewPrivs1; ordinary Python parent CapEff0.
- Overflow scenario: guest-root C fixture deliberately fills the8192entry map with
  impossible PID0 test keys. Subsequent transitions generate capture failure,
  not fabricated before/after Events. Health remains failed across subsequent
  heartbeats; lifecycle production/consumption continues. Reported capture_errors18
  is a count of failure observations, NOT18 proven missed transitions.

Private raw logs/reports are under this plan's git-ignored
`.superpowers/sdd/2026-10-27-credential-change-foundation/` workspace. JSON reports
contain scalar evidence/health only; verifier stderr remains private. A failing
earlier Rust run exposed parallel inherited-FD and fast-exit test-harness races;
fixtures now serialize intentional inheritance and accept an already-exited child's
empty FD table while requiring the intended HELLO/FATAL socket exchange.
One final normal-scenario attempt failed because its C fixture timed out before
the probe was launched. It is not counted as a pass. Immediate same-call launch
after the fixture's ready/PID output fixed orchestration; both final normal and
overflow proofs were rerun against the exact candidate SHA above.

## Outstanding hard gates

Native reentry/read-fault injection, namespace-root distinction, exec de-threading,
ring saturation/loss and unsupported-credential-with-working-lifecycle acceptance
are NOT yet verified. Mixed-stream starvation/backpressure/restart coverage needs
expansion. No portability claim beyond this one guest kernel. Task1 completion and
Task2 are gated on the remaining approved tests; smoke is not a substitute.

API/agent/launcher/PostgreSQL suites were not run for this helper-only partial slice;
those applications are unchanged. Full-feature verification/fresh review remain later.
