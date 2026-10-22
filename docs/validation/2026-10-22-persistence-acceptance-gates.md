# Persistence acceptance gates — 2026-10-22

Update after this audit: the user approved the written compatibility amendment
and scoped installation/testing. `feature/persistence-systemd-profiles` now
implements report/profile2 validation and non-dumpable guards; see current
`docs/progress.md`. The missing full adapter/receipt/lifecycle/installed proof
below remains missing. Earlier decision-request wording is historical, not an
additional approval requirement. No host configuration has been changed.

This is a read-only state audit and decision request, not host-install consent or
a changed acceptance policy. Branch `feature/persistence-verifier-hardening` starts
at `599c310`. No privileged artifact, unit or host policy was changed.

## Current implementation and missing proofs

| Boundary | Current evidence | Remaining requirement |
| --- | --- | --- |
| Native scanner/bootstrap/confinement | Native code and rootless kernel fixtures | Consented installed-root acceptance |
| Native acquisition | Fixed executable, manager selection, pinned kernel metadata and bounded session | Actual installed executable provenance and supported-host proof |
| Ordinary-user coordinator | Bounded pipe/socket sequencing and partial report validation | Complete typed snapshot/full acceptance adapter; no `VerifiedAcceptance` yet |
| Recovery | Temporary-file upgrade tests distinguish completed refusal from uncertainty | Receipt v2 and production lifecycle integration |
| Persistence Event/rules | Not integrated | Original Tasks 3–6, still gated |

Passing local tests is not proof that the installed collector can be enabled.
The missing adapter, receipt and runtime integration are implementation work;
they must not be misreported as merely a host-permission problem.

## Read-only host observations

On 2026-10-22:

- `systemctl show aegisx-persistence.socket` reports `LoadState=not-found`, empty
  FragmentPath and DropInPaths. No installed socket was tested or started.
- `/usr/libexec/aegisx/aegisx-persistence-helper`,
  `/usr/libexec/aegisx/aegisx-persistence-verify` and the fixed template under
  `/etc/systemd/system/` are absent.
- `/usr/lib/systemd/system/service.d/10-timeout-abort.conf` exists, root:root,
  mode 0644, SHA-256
  `ae6b234f92bc22f1201a7572b59b454c9809f33c80d13f361b9674e1801acc37`.
  Its only active setting is `[Service] TimeoutStopFailureMode=abort`.

The socket's empty DropInPaths while absent is **not** proof of a clean future
service's effective configuration. The global service drop-in is a compatibility
gate because current selection/installer policy refuses drop-ins. This audit
does not claim the absent installed verifier actually ran and rejected it.

## Decision required before changing this boundary

The approved plan explicitly says global distro overrides are an unsupported-host
result, not something to remove or ignore. Implementation approval is not approval
to loosen that rule.

- Preserve the existing rule: this Fedora service profile remains unsupported;
  finish code for supported hosts without claiming local installed acceptance.
- Proposed alternative for approval: a separately reviewed, versioned Fedora
  compatibility profile. Recognize only the fixed root-controlled distro file,
  validated identity/content and reviewed effective settings; reject extra,
  changed or unknown overrides. Bind the chosen policy identity/evidence to the
  eventual full acceptance report. Kernel capability, filesystem, client UID and
  lifetime bounds remain mandatory and cannot be waived by this profile.

The second option is a proposed design/security-boundary change, **not implemented
or approved**. Effective-setting safety, completion behavior and installed tests
still have to be established; the current file hash alone proves none of them.
Do not remove/mask distro configuration, relax SELinux, grant additional rights,
fake an acceptance digest or enable the collector to bypass the decision.

Host installation/privileged tests require separate explicit consent after the
implementation is ready. Source replacement tests must also obey the existing
no-overwrite rule; if installed proof cannot safely be obtained, report the gate
unproven rather than changing host crontab or counting a fixture as installed proof.
