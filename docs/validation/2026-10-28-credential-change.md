# Credential foundation — VM and pipeline acceptance, 2026-10-28

Scope: `feature/credential-change-foundation`, not main/daily-host activation.
This validates bounded credential observations, failure isolation and one low-risk
rule. It is NOT malware certification, exploitation attribution or prevention.

Follow-up: [operational and portability acceptance](2026-10-28-operational-portability.md)
records the later0008 drift repair, real sudo/PAM/background/rollback/uninstall
acceptance and second-distro native tests. Counts/gates below are the original
handoff checkpoint, not a claim those later checks are still pending.

## Environment and authorization

- Authorized disposable QEMU/KVM Fedora44 guest, kernel6.19.10-300.fc44.x86_64;
  machine ID2093e92eba0c4937af6d20604a47828a. Root-owned authorization record binds
  purpose/disposable/user approval to this machine. No shared host filesystem or
  production tokens/database; inbound SSH is loopback-only, NAT permits dependencies.
- Python3.12.14 ordinary UID1000. Root is used only for fixed guest fixtures/helper
  placement. Helper has exactly CAP_BPF,CAP_PERFMON; all four process capability
  sets are zero after initialization and NoNewPrivs=1. No root Python/sudoers edits.
- Normal helper SHA256
  `2a95b8f0a1b9dcf12c7ed684b265f5333e35cfba7c6c82705ae03b61bed6f6c1`.
- Dedicated PostgreSQL17 container on127.0.0.1:55438; separate databases for
  retained native evidence and destructive migration/full-suite tests. Test API
  listens only127.0.0.1:58038, reached by the owned VM via QEMU's10.0.2.2 alias.
  Dedicated fixture consent receipts are not installation on the daily host.

## Native observations and failures

The complete native helper matrix is recorded in
[helper acceptance](2026-10-28-credential-helper-acceptance.md): main/nonleader
drop/regain, denied gain, no-op/capability-only suppression, namespace change,
nonleader exec, leader exit with surviving task, actual PID reuse,8192entry pending
overflow, occupied-key cleanup, actual probe-read EFAULT, unsupported hook, ring
loss, v1 compatibility, capability drop and graceful restart/shutdown.

Private failure variants are test-only source patches, never product environment
switches. Actual PID-reuse guest limit was restored4194304. A real duplex send/ACK
deadlock was found, reproduced in a small-socket Rust regression, fixed and rerun.

Native install support proof also passes: one ordinary-user child enters a private
user namespace, the real helper reports its credential commit, component health is
active/loss-free and graceful shutdown succeeds. This is not host-root acquisition.
Hosts denying user namespaces fail this proof conservatively; no authority fallback.

## Final isolated native pipeline

`validate-credentials-safely.py` invokes the opt-in native agent acceptance test
only after ordinary-user, exact VM identity, virtualization, recorded authorization,
root-owned/cap-limited helper and feature/lifecycle receipt checks. A backend-only
synthetic Event or healthy lifecycle status cannot substitute for credential proof.
The native test itself checks real v2 frames and active credential HEALTH.

Final isolated run:

- Five actual credential Events; main task0→1000→0 and nonleader0→1000→0;
  the denied child's successful drop is evidence, its denied gain is not invented.
- Twelve total lifecycle/credential Events committed to private FULL/WAL SQLite
  before ACK. Exact journal reopen, local UUID replay and refused-network buffering
  pass; the test then delivers pending data and replays each batch without duplicates.
- PostgreSQL read-only audit checks exact before/after payload, process identity,
  Event links, CLI projection, twelve persisted Events and exactly two
  `EFFECTIVE_UID_ZERO_TRANSITION` Detections, both low/10. Zero Candidates/Incidents.
- Kernel-return→agent-receive latency0.735–13.313ms for these five records;
  HTTP ingestion round trip38.774ms for this batch. This is a small lab sample,
  not a throughput/SLA or full end-to-end blocking metric. Delivery was intentionally
  delayed until the capture/offline/reopen checks completed.

Private raw report: `~/.local/state/aegisx-lab/credential-vm-20261028/credential-foundation-evidence/native-pipeline-isolated.json`; no bearer token
is exported. Helper-only CPU/RSS samples are in the linked Task1 report and do not
measure full kernel BPF cost. Retained native evidence is separate from migration
fixtures; auditing it never migrates/deletes it.

## Verification and failures disclosed

Focused RED→GREEN contract/rule, durability, consent, rollback, coverage and validator
tests were run. Executable installer transaction tests use real file operations with
simulated file-capability commands; they are not a claim of interactive sudo/PAM
acceptance. Native capability/attach behavior is separately tested on the real guest.

Final counts: API/PostgreSQL288; agent288passed plus1native opt-in skip in ordinary
host/VM suites, native pipeline separately passed; launcher166host/VM; Rust29.
Full checks and counts are also recorded in `docs/progress.md`.
Rust29tests, fmt/clippy; API/PostgreSQL, agent, launcher; Ruff format/check, configured
strict mypy, Compose config, foundation and whitespace checks were executed.
Alembic current/heads agree at0007_realtime_process_identity.

**Known pre-existing failure:** `alembic check` reports two check-constraint name
differences (`ck_events_ck_events_non_negative_*` versus model `ck_events_non_negative_*`).
It is not marked passing and was not hidden by changing migration comparison rules.
No new schema migration or change to constraint semantics was introduced here.

Harness failures were preserved and diagnosed: missing staged install script;
test-only uncommitted SQLite mutation; support probe checking capabilities before
first HEALTH / sending an ACK-only field in shutdown. An initial full-suite run
shared retained native test data with a migration round-trip, which legitimately
dropped/recreated promoted columns and broke global fixture counts. Databases were
separated, native capture was rerun, and only the final isolated report is current
acceptance evidence. No live database was involved or silently repaired.

## Limitations / release gates

Final fresh review found an Important outage-accounting defect: a failed helper
session closed credential gaps before backoff/retry. Six RED→GREEN regressions
exercise active/failed/unavailable sessions, multiple failed starts and explicit
shutdown against real SQLite with a controlled clock. The fix keeps the interval
open through retry, marks credential status failed/unavailable rather than active,
and closes only on active credential HEALTH or deliberate service shutdown.
Lifecycle membership and ACK handling are unchanged. This is a deterministic
coordinator/journal regression, not a claimed native kernel disconnect benchmark.

- One Fedora kernel/x86_64 native acceptance only; second distro/kernel/aarch64
  acceptance is still pending. CO-RE is not a promise of universal compatibility.
- Finite rings/pending map/ACK queue and disk quota can lose coverage under overload;
  loss is visible, not reconstructed from polling. Uncommitted pending retry is RAM
  only and cannot survive process death during unavailable storage.
- Capabilities, groups/LSM, override_creds and direct memory corruption are not
  covered by this scalar commit collector. Raw ID0 is not an exploitation verdict.
- Consent is not runtime health or endpoint attestation. Power-loss installer
  recovery, signed standalone packaging and interactive sudo/PAM UX remain separate.
- No new Incident promotion, Policy/Decision, response/blocking, AI or UI work.
  Publish/review the feature branch before any main merge or daily-host activation.
