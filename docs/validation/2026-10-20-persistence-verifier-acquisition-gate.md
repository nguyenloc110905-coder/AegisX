# Persistence verifier acquisition gate — 2026-10-20

Status: **Task 2 incomplete; privileged verification acquisition needs a design
decision before implementation.** Tasks 3–6 remain gated. This report changes no
approved architecture, permission, Event, journal or Incident semantics.

## Finding

The installer requires a real installed-sandbox verifier before accepting a
release. The existing process-profile validator is pure, and the procfs reader
and its worker deliberately refuse root/set-ID Python. They can inspect an owned
ordinary-user fixture, but do not supply authorized access to root-process
namespace/FD metadata. Wrapping that reader in a worker bounds waiting; it does
not change its access rights.

The approved bootstrap amendment requires actual process/mount/FD inspection but
does not specify the privileged acquisition interface for an independent
verifier. Its collector protocol remains snapshot/status only, and the collector
must not gain caller-selected stages, paths or a generic privileged inspection
API. Neither a root socket peer nor the collector's own readiness report replaces
independent acceptance. The installer callback's digest must not be manufactured
from a partial process check.

This was already documented as missing. The present check confirms that it must
be resolved rather than treating the completed ordinary-user components as an
end-to-end verifier. No new scanner defect or privilege bypass was demonstrated.

## Read-only host evidence

Invoking UID: 1000. Kernel: `7.2.8-200.fc44.x86_64`; systemd: `259.9-1.fc44`.

| Check | Actual result |
| --- | --- |
| `readlink(/proc/self/ns/mnt)` | Readable. |
| `readlink(/proc/1/ns/mnt)` | Refused, errno 13. |
| Enumerate `/proc/1/fd` | Refused, errno 13. |
| Fixed installed helper path | Absent. |
| Fixed socket/service template files | Absent. |
| `systemctl show aegisx-persistence.socket` | `LoadState=not-found`; empty fragment/drop-ins. |

PID 1 is only a characterization of access to an existing root process, **not**
an installed Persistence helper test. No root helper exists here to test its
specific live metadata, confinement or lifecycle. This result must not be counted
as installed-service acceptance or as a full target-kernel compatibility verdict.

Only existence, access outcome and selected unit properties were reported. No
configuration contents, credentials, argv, environment or raw FD targets were
printed. No sudo, installation, service activation, capability change, host config
write, evidence deletion or process signal was performed.

## Decision required

Three possible directions, not yet implemented or approved:

1. **Recommended: a fixed, one-shot native acceptance verifier**, separately
   trusted/installed and invoked only during explicit verification consent. It
   selects only the owned installed Persistence unit/process incarnations and
   acquires bounded kernel evidence; it is not a daemon or an agent permission
   upgrade. Its privileges, trusted binary identity, lifetime/cleanup, output and
   negative-probe mechanisms must be specified and reviewed first. This adds a
   privileged component to the trusted computing base.
2. Fixed privileged distro-tool probes orchestrated by the ordinary-user
   installer. Less native code, but trustworthy process selection, pin lifetime,
   complete output bounds and cleanup across multiple privileged subprocesses
   still require a concrete design. They are not automatically equivalent proof.
3. Remove independent acceptance and trust only the collector's own report.
   Rejected as an implementation shortcut: this weakens the approved gate.

Running editable checkout Python as root, granting inspection capabilities to the
Python agent, disabling SELinux, introducing passwordless sudo, or adding a
general-purpose root endpoint are not proposed alternatives.

The new privileged verifier is a proposal, not approval to implement or install
one. An amended specification and implementation path must define acquisition
before continuing the real installed acceptance gate. Existing components and
their tests are preserved; no more ordinary-user wrappers will fix this gap.

The earlier 3–5 day estimate was conditional. It is not a delivery commitment
while the privileged acquisition design and real-host feasibility remain open.
