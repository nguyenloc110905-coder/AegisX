# Task4 — independent provenance consent and installer foundation

Feature worktree only, after2f6e82b. No daily-host helper, service, consent,
configuration or database activation; no rule/score/Incident/response change.

## Behavior

`provenance-check/status/enable/disable` are available in the checkout launcher.
Check/status are read-only and do not acquire/create launcher state, prompt,
install or start services. They separate preliminary checks, installed consent,
native proof, actual runtime and backend read-back; consent is not health.

Enable requires explicit confirmation (`enable` interactively or `--yes`) and
the existing exclusive LauncherState lock, so an active user worker refuses the
mutation. The command does not stop or restart services automatically: the caller
stops first and explicitly starts only after success. This preserves the earlier
credential installer pattern; no implicit restart boundary was introduced.

Configuration snapshots preserve old bytes/mode. Installer staging keeps exact
CAP_BPF,CAP_PERFMON, verifies helper hashes before/after activation, runs lifecycle
and new provenance proof as the invoking ordinary user, and grants only explicitly
requested feature consent. Unrelated credential receipt bytes are preserved during
provenance enable, not renewed. Credential/lifecycle-only helper upgrades leave
provenance receipt bytes unchanged; a changed helper hash makes it stale.

New root-owned consent uses the protected per-UID path already defined by the
agent consumer. Its temporary user-owned payload is never executed with privilege.
Copy into a protected root staging file, recheck copied hash, sync file, rename and
sync directory precede acceptance. Default production ancestry must be root-owned,
non-symlink and non-writable by group/other. Custom-prefix unit tests explicitly
run without elevation and do not claim root ownership.

Normal proof/staging/hash/rename/sync/receipt/cleanup failures restore old helper
and exact old receipt/configuration bytes. A failed restore explicitly requires
manual recovery instead of declaring success. Feature-only disable removes only
its consent and configuration flag, preserving helper, other feature settings and
evidence. Missing sync is refused before deleting a receipt.

## Native evidence, and what it does not prove

Same release helper SHA256 on both owned disposable guests:
`5b063efb36053839b1532c7b18a174cde83ae8c7a8f347c8ccbe4e7cd98dff84`.

- Fedora44/kernel6.19.10/Btrfs: ordinary-user AGXR3 proof passed.
- Ubuntu24.04/kernel6.8.0-147/ext4: same proof/helper bytes passed.
- Before exec the standalone proof retains `/usr/bin/true` FD, checks fdinfo/
  mountinfo for kernel device, fstatfs magic and fstat inode/type/link count.
  It requires exact available metadata, zero reported loss, consistent counters,
  dropped helper capabilities, ordered ACK-before-shutdown and clean helper exit.
  Only the two proven filesystem-oracle cases are accepted; others fail closed.
- A real root-owned protected receipt was separately staged/renamed/synced by the
  authorized Fedora VM administrator. The actual ordinary-user agent consumer
  (no simulated ownership/xattrs) accepted the exact helper/capability binding
  and rejected off/path mismatch. This is not API persistence proof.

The lab account has no pre-existing sudo authorization (`sudo -n -l` denied).
No sudoers/group/security-policy workaround or root Python was used. Consequently
**ordinary-user CLI→sudo/PAM installation is not claimed as native acceptance**:
transaction commands/rollback are exercised on a real unprivileged custom prefix;
native capability/receipt operations above are separate administrator fixtures.
Full interactive OS-authorized installer acceptance remains a release gate.

Test receipt and helper capabilities were removed; both guests powered off. Their
overlays were used, not writable backing images. Existing guest/main services and
daily-host helper remain untouched. No malware, root gain or response execution.

## Verification

Whole launcher216passed; agent401passed/1authorized-native-VM skip; Rust43passed/
1native opt-in ignored. The ordinary suite skips are not counted as native proof.
Ruff check/format, strict mypy14launcher/31agent, script lint, release build,
foundation, Compose config and whitespace pass. API source is unchanged in Task4;
the last complete API/PostgreSQL457/1skip is Task3 evidence, not rerun here.

TDD RED covered missing installer/CLI/proof, duplicate status authorization,
ordered controls, missing-sync refusal and failed-restore diagnostics. Fault
injections cover proof, receipt copy/hash, helper swap, lifecycle/credential
receipt rename, file/directory sync, provenance rename and backup cleanup.
Full branch independent review and Task6 pipeline/pressure proof remain pending.
