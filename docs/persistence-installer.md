# Persistence installer transaction — development checkpoint

Date: 2026-10-20. Branch: `feature/persistence-evidence`.

This documents the internal lifecycle implementation, not an installed feature or
a replacement for the approved bootstrap amendment. Task 2 is still incomplete.
There is no `persistence-enable`, `persistence-disable` or `persistence-status`
CLI yet. Existing process/eBPF capture and authoritative evidence are unchanged.

## Responsibilities and trust

`tools/launcher/src/aegisx_launcher/persistence_installer.py` performs read-only
artifact/runtime inspection and renders fixed systemd units.
`persistence_transaction.py` orchestrates installation as the ordinary user. It
refuses UID 0/set-ID invocation; editable Python is never run as root. Explicit
confirmation is mandatory. Root operations use absolute trusted distro tools,
argv without a shell, and `sudo -- /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C`.
No supplied password is accepted or stored. Each tool has a 30-second caller
timeout; this is not proof that all privileged descendants stopped on timeout.

Production destinations are fixed:

| Role | Path | Mode |
| --- | --- | --- |
| Native helper | `/usr/libexec/aegisx/aegisx-persistence-helper` | 0755 |
| Authorized UID policy | `/etc/aegisx/persistence-collector.json` | 0644 |
| Socket | `/etc/systemd/system/aegisx-persistence.socket` | 0644 |
| Service template | `/etc/systemd/system/aegisx-persistence@.service` | 0644 |
| Runtime provisioning | `/etc/tmpfiles.d/aegisx-persistence.conf` | 0644 |

Managed files must be regular, root-owned, single-link, exact-mode and without
file capabilities, beneath non-writable root-controlled directories. Staging and
backup names are fixed `.installing` / `.previous` siblings. The boot-enable link
may only name the managed socket. Foreign fragments, any systemd drop-ins and
unsupported lifecycle states are refused, not silently overridden. This includes
distro-wide service drop-ins: host compatibility still requires explicit review.

The private user-owned 0700 state directory contains a 0600 consent receipt.
Receipt checks reject duplicate JSON keys, malformed fields and unsafe parents;
reads/writes revalidate its ancestry. A receipt alone cannot adopt another UID's
root-owned policy. It is an unsigned operational receipt, not remote attestation
or tamper-proof audit storage.

## Install / upgrade sequence

1. Require explicit consent and a verifier adapter. Inspect the source ELF and
   trusted dependency closure without executing the source artifact.
2. Refuse stale transaction files/lock or unsafe paths, then acquire the exclusive
   root-owned directory lock. Snapshot old hashes, receipt and socket state.
3. Stage all five files and verify hashes before interrupting an existing collector.
4. Stop the owned socket/instances, disable boot activation, and move the old files
   to backups. On first install, do not stop/disable a nonexistent socket unit;
   still stop any loaded instances of the exact owned template.
5. Activate/hash the staged files, sync directories and reload systemd. Provision
   the fixed runtime directory/admission file without truncating existing state.
6. Check effective unit ownership/overrides, start the socket temporarily and run
   the required installed-sandbox verifier.
7. Only after a valid proof digest, enable boot activation, check enabled/active
   state and final payload hashes, then atomically replace and fsync the receipt.
8. Remove verified old backups and release the lock. Report recovery-required if
   cleanup fails; do not roll back a committed release whose backups may be gone.

Receipt version 1 records the authorized UID, transaction UUID, UTC consent time,
all five payload hashes, inspected dependency paths/hashes and sandbox-report
SHA-256. Install currently repeats verification even for an identical artifact;
it is not an optimized no-op upgrade.

## Failure / disable contract

| Condition | Behavior |
| --- | --- |
| Consent or verifier absent | Refuse before privileged operations. |
| Completed command or verifier fails before commit | Restore old files, exact receipt and prior socket enabled/active state when safe. |
| Staging fails before quiescing | Preserve old running collector; clean safe partial staging. |
| Receipt replacement succeeds but directory fsync fails | Restore the previous receipt/release; commit was not declared. |
| Collector stop fails during rollback | Do not replace possibly live files; retain lock/backups for manual recovery. |
| Privileged command times out or is interrupted | Completion is uncertain. Do not race a potentially running descendant with rollback; retain lock/files for inspection. |
| Cleanup fails after commit | Keep the new release/receipt; retain recovery lock and report recovery-required. |
| Repeated interrupt, stale lock/backup or SIGKILL/power loss | No automatic speculative recovery. A later operation refuses ambiguous state. |

Disable requires its own confirmation, a coherent receipt and matching installed
policy/files. It stops/disables only the fixed Persistence units, removes only
the five managed files/receipt and preserves the admission record. Journal data,
existing Events, Detections, Incidents, eBPF helper and realtime consent are not
targets. Disable with no managed installation is a no-op without commands or
state-directory creation. Neither runtime directory nor unrelated user data is
recursively deleted.

The admission file `/run/aegisx-persistence/rate` must be root-owned, regular,
single-link, mode 0600 and size 0 or 64. Tmpfiles uses `f`, not `f+`; failures,
upgrades and disable never truncate/refund the admission record.

## Verification and remaining gate

The transaction test suite uses isolated temporary paths and a fake privileged
command/systemd boundary with real file copies, modes and renames. Its verifier
returns a deliberately synthetic digest. These tests prove transaction behavior,
not systemd confinement or actual host acceptance. They never run sudo.

Still required before exposure/deployment:

- A real, bounded installed-sandbox verifier adapter. A snapshot, root peer or
  caller-supplied digest alone is not proof. Inspect actual mount/FD allowlist,
  capabilities, namespace confinement, owned-worker lifetime and negative probes.
- Wire separate CLI consent/status/enable/disable to that verifier; do not use a
  placeholder callback. Review target-host systemd drop-ins and SELinux labeling;
  do not weaken confinement or disable SELinux to pass installation.
- Consented installed-service tests, including runtime admission persistence,
  source replacement and real systemd upgrade/disable/rollback. No host service
  or privileged artifact has been installed by this checkpoint.
- Tasks 3–6 (journal baseline, new config Events/rules and end-to-end acceptance)
  remain gated by installed sandbox acceptance.

Read `tests/test_persistence_transaction.py` beside the transaction module for
failure injection, evidence preservation and post-commit recovery cases.
