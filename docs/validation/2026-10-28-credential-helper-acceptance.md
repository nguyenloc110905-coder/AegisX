# Credential helper acceptance — 2026-10-28

Scope: approved credential plan Task1 only. Agent/API/receipt/rule integration is
not included in this acceptance. No malware-efficacy or cross-distro certification.

## Environment and artifact

The same explicitly authorized private Fedora44 QEMU/KVM guest from the
[initial slice](2026-10-28-credential-native-slice.md), kernel
`6.19.10-300.fc44.x86_64`, was used. Ordinary-user Python, fixed guest-root C fixture,
root-owned fixed-path helper, exact CAP_BPF,CAP_PERFMON, no production identity/DB,
shared host filesystem, host helper replacement or host service restart.

Normal candidate SHA256:
`2a95b8f0a1b9dcf12c7ed684b265f5333e35cfba7c6c82705ae03b61bed6f6c1`.
The installed guest candidate hash and restored guest pid_max4194304 were checked.
Fault candidates are private builds of the same Rust sources with one explicit
[test-only BPF patch](../../components/ebpf-helper/tests/native-faults/README.md).
They were restored to the normal candidate after tests, including failed attempts.

## Native matrix

| Case | Expected evidence / failure behavior | Result |
|---|---|---|
| Normal UID changes | main/nonleader0→1000→0; denied child's permanent drop only | PASS,5credential records |
| No-op / capability-only / denied gain | no fabricated UID/GID/namespace transition | PASS |
| User namespace | raw euid0→0 with namespace level0→1 and changed inode | PASS |
| Exec de-threading | nonleader change attributed to original full process/task identities, then exec completes | PASS |
| Leader exits first | surviving nonleader still attributed to its original process incarnation | PASS |
| Actual PID reuse | same PID with distinct process/task start times remains separate | PASS,1330credential/1335lifecycle records, zero reported loss |
| Pending8192 exhaustion | failed/capture_failure, no invented records, lifecycle continues | PASS |
| Occupied pending key | poison rather than overwrite; return removes entry; later health stays failed | PASS, cleanup confirmed |
| Native read EFAULT | failed/capture_failure, no root-valued default evidence, lifecycle continues | PASS |
| Missing fentry target | unavailable/unsupported with0credential counters; lifecycle continues | PASS |
| Ring saturation | failed/record_loss remains sticky; lifecycle continues | PASS,7710submitted/16290lost in the initial run |
| Graceful shutdown / restart | acknowledged helper shutdown; fresh instances usable after failures | PASS |
| Legacy v1 | unchanged lifecycle proof,128process load, forced own-helper kill | PASS, CPU0.010s/RSS5396KiB |

Every received lifecycle/credential record is counted independently against HEALTH
consumed counts and component watermarks; transport sequence/session order is checked.
The native parent ACKs receipt only: durable journal/backend ACK acceptance belongs
to Task2 and must not be inferred from this matrix. Both initial and post-failure
health preserve separate component meaning. Repeated failed heartbeats never resume
the component silently.

After attach, helper effective/permitted/inheritable/ambient capabilities are0 and
NoNewPrivs1; parent UID1000/CapEff0. Reports measure helper process CPU and peak RSS
against5seconds/128MiB bounded-test budgets. The PID-reuse run used0.020CPU seconds
and22464KiB peak RSS. These measurements exclude kernel BPF CPU and map memory;
map/ring bounds remain fixed rather than inferred from RSS. Mapped ring pages may
contribute to RSS; this is not a complete accounting of kernel allocations.

## Defect found and repaired

PID-reuse load initially timed out sending ACK: blocking writes in both directions
could deadlock. A small-socket Rust regression reproduced it in2seconds. The repaired
helper sends nonblocking and drains strict peer controls into a bounded10000entry
queue while waiting for writable capacity; Session applies them in order in the
main loop. ACKs beyond physically transmitted sequence are rejected. A stalled send
fails after a bounded30seconds; it does not silently discard or reorder a record.
The native workload passes on the repaired artifact. Commit: `5b76be4`.

Test harness failures were not hidden: the reentry syscall fixture initially had
nonzero reserved bpf_attr bytes (EINVAL), now fully memset; health assertions were
changed to wait for actual failure within a deadline rather than assume which exact
heartbeat observes it. The first EFAULT run stopped after3failed heartbeats while
requiring4total; this test-loop inconsistency was fixed and rerun. The initial
PID-reuse failure above was a product bug, not excused as a fixture failure.

## Automated checks and boundaries

Rust29tests, Cargo fmt/clippy with warnings denied, release build, C fixture strict
compilation, shell syntax, fault-patch applicability, foundation and whitespace
checks pass. V1 golden packets remain byte-identical. Private native JSON/stderr
is under this plan's ignored `.superpowers/sdd/2026-10-27-credential-change-foundation/`
workspace; `accept-*` files and `vm-pid-reuse-fixed.json` are the acceptance runs.

No backend schema, agent journal, credential rule, consent enablement, Incident
promotion or blocking claim follows. One supported kernel tested; second distro is
still a release gate. An authenticated source is not attestation against a compromised
endpoint. Existing `process.exited` explicitly means process-leader exit, not proof
that every task in that thread group has stopped.
