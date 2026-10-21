# Persistence acceptance verifier — privileged acquisition amendment

Date: 2026-10-20
Status: **Written specification approved in chat** by the user's 2026-10-20
"làm đi tốc độ" after the written-spec handoff. The implementation plan awaits
review; host installation still requires separate consent.

## Intent and precedence

Close the [privileged acquisition gap](../../validation/2026-10-20-persistence-verifier-acquisition-gate.md)
so Task 2 can proceed toward real installed acceptance, rather than adding more
ordinary-user readers that cannot inspect the root collector. The user permits
necessary higher privileges; this design interprets that as an explicit,
task-specific privilege grant, not permanent root access for the application.

This amends the acceptance/acquisition boundary only. The
[bootstrap amendment](2026-10-15-persistence-bootstrap-amendment-design.md) and
[original design](2026-10-09-persistence-evidence-foundation-design.md) remain
binding for source roots, collector capabilities, protocol v1, time bounds,
Events, atomic journal admission, retention and Incident behavior. No Response,
AI, UI, notification, malware verdict or attack pack is added.

## Selected architecture

Add a second native executable, installed at the fixed path
`/usr/libexec/aegisx/aegisx-persistence-verify`. It is a one-shot acceptance tool,
not a daemon, setuid program, file-capability executable, client-selected stage of
the collector, or a generic privileged inspection service.

```text
ordinary-user installer: separate informed consent
  -> trusted fixed sudo/env invocation -> installed native verifier
     -> select owned service through system manager and kernel evidence
     -> pin live process/binary/namespace identities; acquire bounded metadata
     -> typed local acquisition report; retain pins until final recheck
  -> existing pure profile validator + remaining full acceptance checks
  -> only complete acceptance may produce the installer's proof digest

ordinary-user client -> existing collector socket -> confined collector
```

The native verifier observes; the existing ordinary-user client creates the
collector connection. A root verifier must not impersonate that client: collector
peer-UID authentication remains unchanged. Neither executable accepts a caller
PID, root, executable, unit, command, output path, configuration path or shell text.

Rejected alternatives: granting capabilities to Python; running checkout Python
as root; trusting only a collector self-report; or using many root tool processes
without a single pinned acquisition lifetime. The existing ordinary-user reader
remains useful for tests/diagnostics, not as the privileged acquisition backend.

## Privilege budget and user consent

| Component | Granted authority | Lifetime |
| --- | --- | --- |
| Agent/API/console | No new root identity or capabilities | Normal application lifetime |
| Existing native collector setup | Existing four-capability bootstrap profile, unchanged | Per connection, existing service deadline |
| Existing scanner/supervisor | Existing DAC_READ_SEARCH-only / zero-capability profiles | Per connection |
| Native verifier startup | Root execution; SETPCAP used only to reduce its own bounding set | Before untrusted control input/inspection |
| Native verifier acquisition | Root identity; effective/permitted/bounding exactly DAC_READ_SEARCH and SYS_PTRACE | At most one bounded verification session |

Verifier inheritable/ambient sets are empty. Startup must irreversibly discard
all other capabilities, including SETPCAP itself, and set NoNewPrivs before
reading coordinator input. It must refuse if this exact profile cannot be
established. Root exec necessarily introduces a short trusted initialization
stage before reduction; it is not claimed to start with only two capabilities.

SYS_PTRACE is proposed for kernel checks gating cross-process procfs inspection,
not permission to attach, debug or modify target memory. DAC_READ_SEARCH is for
required directory/metadata access. These capabilities are powerful: the kernel
does not scope them to an AegisX unit. Fixed native selection, bounded lifetime
and syscall restrictions are therefore security boundaries, not cosmetic checks.
No PTRACE syscall, process_vm_readv/writev, target memory access, signal to a
target, namespace entry, mount, file mutation, module/BPF loading or external
networking is permitted. The verifier receives no SYS_ADMIN, NET_ADMIN, KILL,
SYS_CHROOT, SETUID or SETGID capability.

Install a default-deny syscall policy after initialization and before reading
coordinator control input. It permits bounded
metadata reads, pidfd liveness checks, read-only directory traversal and fixed
system-manager queries over AF_UNIX, private-pipe control/report I/O and exit.
No exec, child creation or mutation is allowed after confinement. Software path
selection is still part of the trusted computing base: capability names and a
read-only-open filter alone do not prevent a native bug from reading the wrong
file. Do not advertise this verifier as isolated from every host secret merely
because it has fewer capabilities than root.

Installer consent must list the two executables, the collector's temporary setup
rights, the verifier's inspection rights, fixed inspected metadata, time bounds,
retained report fields and disable effects. No password is accepted in API/config,
stored, logged, or piped using sudo -S. Use the user's interactive sudo mechanism;
no passwordless sudo rule. Approval of this spec is not host-install consent.

Future response permissions are separately versioned and consented. Do not keep
extra rights now merely because a future blocking feature might need them.

## Trusted executable and unit selection

- Install the verifier using the existing native ELF/dependency inspection and
  fixed-path transaction, with root ownership, mode 0755, a single regular-file
  link, no file capabilities, and root-controlled non-writable ancestors.
- Include the verifier in staging, backups, post-copy hashes, rollback, disable
  and consent identity. Receipt version 2 adds its file hash and verification
  profile version; it does not silently interpret a v1 receipt as new consent.
  A coherent old installation may be upgraded only after explicit new consent;
  old evidence and the admission record remain untouched.
- The verifier reads only the fixed root-owned collector policy and fixed
  installed files. Environment variables and caller JSON never choose the UID,
  target or expected executable. Use sanitized env/cwd and trusted dependencies;
  verify unexpected inherited FDs are absent.
- Query the actual system manager over its trusted local AF_UNIX connection,
  using native bindings, not shell or subprocess parsing. Require the fixed
  socket/template fragment paths, no unreviewed overrides, expected executable
  and a fresh concrete `aegisx-persistence@...service` invocation. Rootless or
  nested/container manager profiles are unsupported in this initial version.
- Record the initial matching-unit inventory before the client connects. During
  selection require exactly one fresh invocation, nonzero InvocationID/MainPID,
  the expected cgroup-v2 path and exactly the supervisor/scanner relationship.
  Zero, multiple, stale, foreign or changing candidates fail closed; never pick
  the first matching PID. Bound enumeration to 256 records/1 MiB; excess refuses.
- Pin the installed executable and both live process identities with pidfds and
  procfs directory handles. Compare each kernel executable identity against the
  pinned installed inode/hash; reject deleted/replaced binaries, PID reuse,
  changing InvocationID, cgroup membership or parent relationship.
- Pin and verify procfs/nsfs themselves. Procfs magic links for the selected
  process root/executable are deliberate kernel interfaces, not permission to
  follow arbitrary configuration symlinks. Recheck process liveness around use.
  Hold relevant pins through final recheck, not merely until JSON serialization.

## Session coordination and bounds

The ordinary-user installer starts the verifier **before** opening its collector
connection. After its initial unit inventory the verifier emits READY with a
private-session nonce. The installer opens only the fixed collector endpoint and
holds the connection while the verifier observes post-confinement state. The
verifier does not connect as root, change the peer UID, or add a collector command.

Private stdin/stdout use length-prefixed protocol-v1 records, not a public socket.
Control records allow only fixed READY/OBSERVE/FINISH sequencing and a 128-bit
nonce generated by the native verifier; no free-form selector or filesystem path.
Control frames are at most 4 KiB. Extra/duplicate fields, out-of-order/repeated
phases, wrong nonce, partial/oversized frames and EOF fail closed.

Wire termination clarification (2026-10-21): EOF is invalid before both complete
controls. After the sole complete FINISH, the coordinator closes its control
write pipe; the verifier requires terminal EOF before FINISHED. Any intervening
byte or missing terminal EOF within the original deadline refuses. This bounds
the stream and makes repeated/trailing controls observable rather than ignoring
them after a valid prefix. No extra collector command or endpoint is introduced.

One kernel CLOCK_BOOTTIME self-deadline of **12 seconds** covers a verifier
session from native entry, including selection, observations, report I/O and
final liveness checks. It never resets per message. Memory is capped at 128 MiB;
each metadata file read at 64 KiB, each mount inventory at 1 MiB, aggregate report
at 4 MiB. Exact bounds are accepted; one extra byte refuses, never truncates.

The collector's existing 2-second request-read deadline, 5-second scan budget and
8-second service lifetime do **not** change. Observation before releasing the
client request must fit the existing read deadline. A slow host fails this gate;
do not stretch collector deadlines, stop the target or add an inspection pause.
Both live process samples and initial view checks finish before the coordinator
releases its normal collector request. FINISH binds those time-stamped samples
to the same pinned process incarnations and checks their expected termination
through pidfds/system-manager invocation evidence; it does not require a finished
scanner to remain alive or pretend to sample its live FD inventory after exit.
A reused numeric PID is not the pinned process. The verifier may return a failed
or cleanup-uncertain result, never infer success from a missing PID alone.

Multiple acceptance connections, admission intervals and source-replacement tests
use separate sessions. The installer correlates reports using the same boot,
installed release and profile versions; it does not treat a 12-second session as
proof of every multi-connection acceptance requirement.

## Evidence, output and limits of proof

Acquire the existing two process samples per role, namespace identities and FD
inventories, selected executable identities, mount topology, metadata-only root
view inventory, and the fixed admission-file identity. Do not read configuration
contents, argv, environment, maps/memory, credential files or target FD contents.
O_PATH/stat/readlink inventory must not follow observed configuration links.

The privileged side must repeat selection/coherence checks before serializing;
Python still applies strict decoding and the existing pure profile validator.
Output is a typed acquisition report, not an unconditional PASS or a digest
accepted by `PersistenceInstaller`. It contains version/profile, nonce, boot ID,
InvocationID/cgroup, PID/start identities, installed hashes, bounded evidence,
start/end monotonic times and an explicit outcome/failure category. No raw report
is printed in the console or operational logs. Store only a private 0600 report
when explicitly retaining acceptance diagnostics; no caller-selected root output
path is passed into the privileged executable.

Process status Seccomp=2 proves mode, not filter contents. This verifier does not
ptrace/stop a process or acquire SYS_ADMIN to extract filters. Full acceptance
must combine the selected trusted release, actual external capability/FD/mount
checks, its mandatory guarded startup path and harmless denied-operation tests.
Self-probes alone never replace external view checks. If existing full acceptance
requires a claim that these observations cannot establish, report it as unproven
and stop; do not reinterpret this acquisition amendment as permission to weaken
that gate or claim an exact kernel filter-byte attestation.

Root compromise, forged kernel/system-manager evidence and changes that occur and
revert between samples are outside the integrity guarantee. A nonce is session
binding, not a signature. A local report is not remote attestation.

## Failure, cleanup and transaction behavior

The verifier never kills, freezes, ptraces, reconfigures or enters the namespaces
of an observed process. Its self-timer targets only itself. The collector retains
its own existing watchdog, supervisor and systemd cgroup cleanup. Ordinary-user
Python never falls back to root on refusal or spawns a substitute shell probe.

Distinguish REJECTED with confirmed completion from CLEANUP_UNCONFIRMED. A lost
verifier response, signal, timeout, failed reap or uncertain collector lifetime
must not trigger blind file rollback beneath potentially running privileged
processes. Extend the installer's existing command-completion-unknown contract
to verifier/session uncertainty: retain lock/backups, preserve the previous
receipt, report recovery-required and require controlled inspection. A normal
completed verification rejection may use the existing quiesce/rollback path.
No failure deletes Event/Detection/Candidate/Incident evidence or refunds admission.

Installation enables boot activation and writes receipt v2 only after **all**
original acceptance requirements pass, not after this native acquisition passes.
Disable removes only owned managed artifacts/consent and preserves evidence,
admission state and the unrelated eBPF installation. No direct user-facing
verifier command is needed: it belongs inside consented check/enable workflows.

## Required verification before deployment

1. Refuse editable/untrusted executable paths, unsafe ancestors/dependencies,
   setuid/file-capability files, malformed policy, arbitrary args and foreign FDs.
2. Kernel tests confirm exact verifier capabilities, empty ambient/inheritable,
   NoNewPrivs and syscall denial; demonstrate forbidden ptrace/memory/exec/write/
   namespace/network operations cannot be used. No real secrets or malware.
3. Refuse stale/multiple units, foreign fragments/overrides, PID reuse, executable
   replacement, changed invocation/cgroup and procfs/nsfs substitution. Exercise
   actual root-process inspection after separate host consent; ordinary-user
   fixtures cannot prove the privileged access problem is solved.
4. Test real sockets/pipes and native-process exit: every frame/byte/time bound,
   blocked inherited signal mask, silent coordinator, output backpressure,
   duplicate/out-of-order controls, interruption and native self-deadline.
5. Demonstrate coordination stays within the unchanged collector request/service
   deadlines and the collector never accepts a root client or special test mode.
6. Test v1-to-v2 consent upgrade, staging all managed files, verifier-hash mismatch,
   ordinary rejection rollback, uncertain-completion recovery lock, disable and
   preserved evidence/admission/eBPF state.
7. Run native/launcher/agent verification plus the original real installed
   acceptance requirements. Record exactly which checks passed, failed or remain
   unproven. Acquisition success alone does not complete Task 2 or unblock Tasks
   3–6; the original full sandbox gate remains mandatory.

## Review and implementation gates

Before implementation, review this written specification and its additional
trusted executable, capability budget, private coordination protocol and receipt
change. After approval, produce the ordered implementation plan. Host installation
and privileged tests still require their own explicit consent.

Feasibility gates are target SELinux/procfs access, system-manager selection and
fitting acquisition inside the unchanged request deadline. Unsupported behavior
refuses the feature; it does not justify silent privilege expansion or weaker
evidence. Do not offer a new completion date until these gates are measured.

References:

- [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html):
  capability scope, SETPCAP reduction and SYS_PTRACE inspection authority.
- [Process descriptors](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)
  and [process namespaces](https://man7.org/linux/man-pages/man5/proc_pid_ns.5.html):
  procfs inspection interfaces and permissions.
