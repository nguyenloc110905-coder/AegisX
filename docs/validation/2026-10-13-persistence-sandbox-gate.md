# Persistence sandbox gate — 2026-10-13

Status: **Task 2 incomplete; runtime installation paused at a design gate.**
No service/capability was installed and the production entrypoint remains disabled.
Do not start Tasks 3–6 or claim end-to-end Persistence coverage from this checkpoint.

## Verified work

`src/sandbox.rs` adds bounded parsing of the helper's own process status: PID/UID,
effective/permitted/bounding capability mask restricted to DAC_READ_SEARCH,
empty inheritable/ambient masks, no-new-privileges and seccomp filter mode. Actual
PID/effective UID and prctl queries are checked before any filesystem/syscall probe.

The remaining startup predicates require a read-only root mount, inaccessible
home/credential paths and `/proc/2`, an address-space limit no greater than 128 MiB,
denied link/namespace/mount/open-by-handle operations and denied IPv4/IPv6 socket
creation. Dangerous-operation probes deliberately use invalid paths/descriptors
that cannot modify host state. Invalid arguments alone do not count as denial:
only EPERM is accepted for those probes. Credential probes use O_PATH and never
read file contents. A successful network-socket probe is closed without connecting.

TDD observed the new success/status-classification cases fail against a stub, then
pass. Separate RED/GREEN cases catch chmod-only directories mistaken for read-only
mounts, invalid-argument errors mistaken for syscall denial, and visible synthetic
credentials mistaken for a safe view. No real credential content was used.

These are startup guard predicates, **not a proof of complete filesystem-view
allowlisting, actual installed capabilities, or privileged systemd acceptance**.
They are not wired into main while the view-provisioning issue below is unresolved.

## Design gate: source symlinks are resolved before the collector sees them

The proposed narrow RootDirectory view needs host configuration roots made
available inside it. A plain BindReadOnlyPaths setup is insufficient to preserve
the approved no-follow root contract. systemd v259's
[namespace implementation](https://github.com/systemd/systemd/blob/v259/src/core/namespace.c#L1795-L1829)
resolves bind source paths against the host root before mounting them. Its source
resolution permits following symlinks; making the resulting mount read-only does
not recover the original source-path evidence.

Example: if `/etc/cron.d` is a symlink to another directory when the namespace is
built, the collector can receive that directory mounted at `/etc/cron.d`. Its
existing O_NOFOLLOW checks correctly reject a symlink presented directly, but
cannot reject an original symlink that has already been replaced by a bind view.
Thus the presented path alone cannot prove the fingerprinted files are within the
declared host root. Fixed negative checks for shadow/home do not solve this alias.

This finding is based on source inspection, not a privileged exploit or a completed
host mount test. No unsafe unit was installed to reproduce it. Existing scanner
tests verify rejection of raw root/ancestor symlinks; they do not certify the mount
provisioner's source resolution.

A separate existing freshness concern remains: binding `/etc/crontab` in a
long-lived namespace can retain an old inode after atomic replacement. Fresh
per-request namespaces address stale binds but do not solve source-link resolution.
An install-time lstat check alone also leaves a check-to-mount race.

## Required direction before runtime/installer work continues

Do not broaden the view to all `/etc`, ignore symlink provenance, grant SYS_ADMIN
to the scanning helper, or add an unsandboxed fallback.

Recommended investigation: a separately reviewed fixed native bootstrap that pins
only declared roots without following links before constructing the private view,
then removes setup privileges and exposes only the approved read-only collector
boundary. Its identity/freshness attestation, setup capabilities, failure behavior,
artifact trust and real-host acceptance tests must be specified explicitly first.
This is a **proposal**, not approved architecture or implemented privilege setup.

Adding a privileged bootstrap changes the approved security boundary. Request a
design amendment before choosing/implementing it. An alternative with no new
privileged component is acceptable only if it proves equivalent no-follow,
freshness and view confinement; no such proof exists in this checkpoint.

## Verification commands

Run from the isolated worktree:

```sh
cargo test --manifest-path components/persistence-helper/Cargo.toml
cargo fmt --manifest-path components/persistence-helper/Cargo.toml --check
cargo clippy --manifest-path components/persistence-helper/Cargo.toml --all-targets -- -D warnings
uv run --project apps/agent pytest apps/agent/tests -q
uv run --project apps/agent ruff check apps/agent
uv run --project apps/agent ruff format --check apps/agent
uv run --project apps/agent mypy --strict apps/agent/src
git diff --check
```

Native: 53 passed; agent: 291 passed. Cargo format/Clippy, agent Ruff format/check
and strict mypy passed. API/PostgreSQL and launcher were unchanged and not rerun.
The partial work is not deployed or merged into main.
