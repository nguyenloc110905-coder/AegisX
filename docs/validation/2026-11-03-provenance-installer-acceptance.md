# Exec provenance: authorized native installer acceptance

Date:2026-11-03. This closes the pending bounded VM installation gate, not daily
host activation, standalone packaging or universal operating-system acceptance.

## Authorization and isolation

The user explicitly approved a separate administrator account in the disposable
VM. Created a new writable Fedora overlay backed by the stopped native-proof
overlay; previous VM evidence and the daily host were not overwritten. A new
UID1001 account used the existing standard password-authenticated wheel policy.
No sudoers file/NOPASSWD rule was introduced. No root Python, extra helper
capabilities or changes to the original lab user's permissions.

Temporary random credentials were held in private files, never in command-line
values, logs or committed artifacts. A real `sudo -S -v` authenticated through PAM
with a private stdin redirect in the same SSH TTY. `sudo -n -v` then verified the
cached authorization; the actual product CLI's normal `sudo -- ...` calls ran
unchanged. This tests real OS authorization, not a fake runner or root-admin manual
installation. Interactive password-prompt rendering itself was not automated.

## Artifact and actual workflow

Helper SHA256:
`5b063efb36053839b1532c7b18a174cde83ae8c7a8f347c8ccbe4e7cd98dff84`.
Fedora44, kernel6.19.10, Btrfs. Python/launcher/agent remained UID1001.

`tools/launcher/tests/test_provenance_install_native.py` ran against the real CLI,
not direct installer method calls, in30.72seconds. The default `/usr/libexec`
target was initially absent; this was a first installation, followed by real
same-artifact reinstalls and rollback checks.

Observed assertions:

- `provenance-enable --yes` passed real sudo operations, lifecycle/native proofs,
  root-owned helper installation and protected receipt installation under
  `/var/lib/aegisx/consent/1001/exec-provenance-consent.json`.
- All4 independent provenance/credential combinations passed. Enabling provenance
  preserved credential receipt bytes; enabling/disabling credentials preserved
  provenance receipt bytes. Exact helper hash stayed unchanged.
- Actual agent settings/receipt resolver accepted the corresponding enabled
  features and refused disabled ones. Root ownership, modes, hash and capability
  metadata were real OS values, not boundary doubles.
- Injected an ordinary-user native provenance-proof failure before target swap.
  CLI returned1 and restored exact .env, lifecycle/credential/root-owned provenance
  receipts, helper bytes and capability xattr; no staging/backup artifact remained.
  This is pre-activation proof-failure rollback, not a power-loss atomicity test.
- A separate CLI process returned3 while the real launcher flock was held; none
  of those files changed.
- Restored the original proof script, then ran native AGXR3 held-FD verification
  against the **product-installed** helper path, not the earlier `/opt` fixture.
- Finished with both optional features disabled and actual agent guards false.

The test requires explicit VM identity/authorization, an ordinary user and
preauthenticated sudo, private new report output and finite CLI subprocess
timeouts. It does not provision administrators, change security policy or read a
password. On the daily host it is an explicitly declared opt-in skip.

## Verification

- API/PostgreSQL486passed,1 private credential-report skip on a separate suite DB.
- Agent407passed,5 declared native opt-ins; provenance native cases separately
  passed in the [pipeline report](2026-10-28-exec-file-provenance.md).
- Launcher255passed,1 installer-native opt-in skip on host; that case separately
  passed in the authorized VM above.
- Rust43passed,1 native opt-in ignore. Ruff checks/format, strict mypy63API/
  31agent/14launcher, Rustfmt/Clippy, foundation and Podman Compose config pass.
- Existing Alembic0008 head/current/drift and separate migration round trip were
  verified; no migration or evidence/rule/score/Incident change was added.
- Independent whole-branch review's sole material active-status defect was fixed
  by6 RED→GREEN regressions before this installer acceptance. No runtime product
  code changed for this new administrator fixture or acceptance test.

## Cleanup and verdict

Removed installed test helper capabilities, deleted the temporary credential
files and test account's SSH authorization, removed wheel membership, locked and
expired that account. Root-admin readback confirmed it is no longer allowed sudo.
No helper process remained. The dedicated installer VM powered down with serial
evidence; its original backing VM was never started/written during installation.
Files were unlinked; no physical secure-erasure claim is made.

**Exec File Provenance Foundation's defined implementation/verification is
complete on its feature branch.** No daily-host feature activation, main merge,
remote push, background service installation or automatic backend compatibility
negotiation is implied. Full password-prompt UX, Ubuntu's product installer path,
generic filesystems/kernel layouts, hostile-root and crash/power-loss guarantees
remain unclaimed. No new malware detection pack or blocking was added.

The final task-completion command reran all4 component suites after commit
`bb849ed` and passed with the declared opt-ins above. Fresh release build retained
the exact tested helper SHA; fresh Alembic current/heads/check and0008→0007→0008
round trip passed on the separate migration DB. Recorded architectural decisions,
review boundaries and their costs are available in the
[complete decision record](2026-11-03-provenance-decisions.md); no minor finding
was deferred. Integration remains the user's choice, not an automatic side effect.
