# Persistence Evidence Foundation — privileged read-only collector

Date: 2026-10-09
Status: approved in chat on 2026-10-09; written implementation plan awaits review.

## Intent and delivery boundary

Deliver another testable, evidence-first Linux detection slice. The user accepted
sudo installation for a small read-only collector while the agent, API and console
remain unprivileged. Prioritize trustworthy telemetry and independent rules over
rule count. Do not redesign Incident 6A or implement response, AI or new UI.

The first slice covers system-level systemd configuration and cron configuration.
User-level systemd, XDG autostart, shell startup files and other cron spool layouts
are follow-up adapters, not implied coverage. This scope is intentionally smaller
than the complete persistence family discussed in chat.

## Architecture and alternatives

Selected: a separate native read-only helper, installed through explicit consent,
plus bounded snapshots and an unprivileged comparison coordinator. Reuse security
principles from the eBPF installer, not its binary or process protocol. No extra
capability is added to the existing process helper.

An unprivileged-only scanner is simpler but cannot reliably inspect protected
configuration. An inotify/audit collector could provide faster evidence, but
requires overflow/restart handling and, for attribution, another telemetry design.
The selected snapshot slice does not promise realtime file-change detection.

```text
fixed configuration roots -> privileged metadata/hash scanner
  -> authenticated local bounded snapshot -> unprivileged comparison
  -> atomic local Event + baseline commit -> existing telemetry ingestion
  -> pure Detection rules -> PostgreSQL -> existing terminal drill-down
```

## First-slice coverage

- Systemd root: `/etc/systemd/system`. Recognize `.service`, `.timer`, their
  `.d/*.conf` drop-ins, and entries under `.wants`/`.requires` directories.
- Cron: `/etc/crontab` and immediate regular entries under `/etc/cron.d`.
- Unit/dependency symlinks are observed as links; hash their link bytes and never
  follow targets, including `/dev/null`. A link is not proof of service activation.
- Ignore vendor units, `/run` units, cron user spools, periodic-job directories and
  executable targets in this slice. Exclusions are visible in status/manual.
- No arbitrary caller-selected root, home-directory scan or executable-path read.

Regular-file fingerprints contain kind, SHA-256 of bounded bytes, mode, numeric
owner/group and byte size. Link fingerprints contain kind and SHA-256 of link
bytes; do not upload link text. Do not persist raw configuration, environment
values, command lines or script contents. Store root-relative configuration paths
for drill-down, rendered safely and bounded to 4096 bytes. Hashes are observations,
not signatures or maliciousness classifications.

## Privilege and transport boundary

- Install a root-owned native helper and fixed system service outside the checkout.
  Do not execute editable Python/repository files as root.
- Installer shows exact roots, retained fields, access rights, service behavior and
  uninstall effects. Separate consent from existing realtime consent. Never retain
  a sudo password or add unrestricted passwordless sudo.
- Root-owned, non-writable configuration selects the single authorized local UID.
  An authenticated local Unix socket checks peer credentials on both ends; agent
  checks the root helper peer, helper checks the authorized UID.
- Protocol v1 allows only bounded snapshot/status requests. It cannot accept shell
  commands, filesystem roots, output paths, service operations or response actions.
- Expose only declared roots, fixed root-owned runtime dependencies, the boot-ID
  file and the private socket directory in the helper's filesystem view. Host home
  directories and credential files such as `/etc/shadow` must not be readable even
  with the helper's read capability. Use a fixed sanitized startup environment;
  never inherit caller-controlled preload/library or configuration variables.
- Enforce read-only filesystem mounts, no external networking, restricted address
  families and syscall/capability boundaries through the system service. The only
  writable location is its private runtime socket directory. Effective/permitted
  and bounding capabilities are restricted to `CAP_DAC_READ_SEARCH`; ambient
  capabilities are empty. Deny `open_by_handle_at`, `linkat`, mount and namespace-changing
  syscalls so this read capability cannot bypass the declared filesystem view.
  No BPF, SYS_ADMIN, SYS_PTRACE, NET_ADMIN or file-write capability is granted.
  Reading the fixed boot-ID file is the only additional host metadata access.
- Defaults: one client and scan at a time, 30-second cadence, 5-second scan timeout,
  4096 entries, 256 KiB per regular file, 16 MiB aggregate file reads, 4 MiB snapshot
  response, depth 4, helper memory limit 128 MiB. Hard upper bounds are root policy,
  not agent-controlled. Rate-limit requests. Large installations become explicitly
  incomplete rather than silently truncating coverage.
- Validate supported sandbox behavior at enable time. If a required constraint
  cannot be enforced, do not install an unsandboxed fallback or grant CAP_SYS_ADMIN.
- Disable/uninstall removes only owned service/socket/artifacts and consent state;
  retained evidence remains. Test install/upgrade rollback without changing eBPF.

## Snapshot semantics and races

Snapshots carry helper/protocol version, session ID, boot ID, scan UUID, start/end
wall and monotonic times, scope ID, entries and a completeness/failure category.
Validate strict bounds, duplicate paths, root-relative path traversal, kind/hash
formats and local peer identity before comparing anything.

Open roots and descendants through directory descriptors without following links.
Verify file metadata before and after bounded reads. Nonregular files, directory
replacement, denied reads, enumeration errors, file races, encoding failures and
limits make that scope incomplete. Do not open FIFOs/devices or resolve link
targets. Completeness means a successful bounded enumeration, NOT an atomic
filesystem snapshot: rapid changes or restored contents can remain invisible.

Only compare consecutive accepted complete snapshots for a scope in the same
boot. First observation establishes baseline and produces no added/changed/removed
signal. Restart in the same boot resumes durable state only when the last complete
scan is at most twice the configured cadence old and no interruption was recorded.
A longer interval, clock regression or reboot establishes a new baseline and
reports interrupted coverage. An incomplete scan, helper outage or unsafe interval invalidates that
scope's comparison eligibility. Record an explicit coverage gap once per degraded
interval, retain old data, and rebaseline on recovery rather than infer changes
across the unobserved interval. Independent complete scopes may continue.

## Events and durable comparison state

Use `persistence.config_added_observed`, `persistence.config_changed_observed` and
`persistence.config_removed_observed`, source `persistence_snapshot`.

Each event includes scope/family/root ID, relative path, previous/current bounded
fingerprints (null only for absence), previous/current scan IDs, scan intervals,
boot ID and collector policy version. Its timestamp is the current scan completion
time, NOT the exact modification time. No PID, actor, execution, effective service
state or attacker attribution is invented. Reasons say "observed between scans".

Baseline revision, eligibility and snapshot identity must live in the same SQLite
journal as their emitted Events. Add an atomic store operation: check expected
scope revision, calculate differences, admit the complete Event batch under the
existing quota, append Events, and advance baseline in one transaction. An initial
baseline also commits atomically. Never use a separate JSON baseline saved before
enqueue. Failure leaves baseline and Event batch unchanged and reports coverage
degradation through existing gap/sidecar mechanisms.

Use deterministic UUIDv5 IDs derived from device identity, scope, committed prior
revision, new scan UUID, path and operation. A replay uses the identical payload
and UUID; a repeated complete scan without changes emits no Events. Re-observing
the same content after a real remove/add is a separate revision, not a duplicate.

Add two bounded SQLite tables: scope revision/eligibility/last scan metadata and
per-scope entry fingerprints. Migrate schema v3 to v4 transactionally; preserve
v0/v2 upgrade paths, quota accounting, FULL durability and ACK/quarantine state.
On migration failure, preserve evidence and use existing delivery-only degradation.
Baseline metadata has its own bounded size, is included in storage status and is
not claimed to fit inside the Event-payload quota.

Register new Events as SECURITY with local policy version 3 (30-day acknowledged
retention). Add explicit 30-day server retention entries with policy-version bump;
Candidate/Incident protection and unknown-type fail-closed behavior remain intact.
Known scope interruption categories extend the typed coverage-gap model; repeated
failures update bounded operational status rather than generating gap storms.

## Initial rules and scoring

- `PERSISTENCE_CONFIG_ADDED`: validated added observation, supported systemd/cron
  scope, coherent absence/presence evidence; low severity, contribution 5.
- `PERSISTENCE_CONFIG_CHANGED`: validated changed observation, supported scope,
  distinct coherent fingerprints; low severity, contribution 5.
- Removed observations are retained as evidence but produce no initial Detection.

Rules remain independent pure evaluations in the current registry. They reject
malformed, unsupported, irrelevant and initial-baseline data. Link observation
reasons explicitly distinguish a link from a running/enabled service. Changes
may be legitimate administration/package activity; these scores are heuristic
context, never malware probabilities. No command-path/encoded-script rule is
invented when configuration contents are not retained.

Event UUID links remain the authoritative Detection evidence. The authenticated
client source is not cryptographic attestation of a privileged scan. Existing ingestion
deduplication and Event/Detection outer transaction remain unchanged. No new
correlation strategy, Incident promotion policy, aggregate device risk or response
is introduced. These two rules add configuration-change visibility, not proof of
successful malicious persistence.

## Verification and safe demonstration

Required tests: first baseline; unchanged/touch-only; add/change/remove; same-boot
restart; reboot; interruption/rebaseline; supported links and masks without target
reads; root escape/symlink swap; FIFO/device; concurrent file mutation; denied
access; sandbox rejection of credential/home reads and link/file mutations; every
bound; protocol duplication/malformation; peer UID mismatch; hostile
environment; quota and storage rollback; crash/replay; duplicate admission; schema
migration rollback; external SQLite writer/cache invalidation; coverage-gap limits.

Every rule needs match/nonmatch/malformed/boundary/evidence/severity/score tests.
Benign installer/config changes must stay low and produce no Incident or action.
Real PostgreSQL tests must check typed Event ingestion, Detection links, UUID retry,
retention protection and no change to Incident 6A. Existing console reads must
display the new Event without interpreting it as execution or an attack verdict.

Safe demo uses isolated fixtures by default. Real-host validation requires
explicit consent, uniquely named owned systemd configuration, no enable/start,
no cron scheduling and no overwrite of existing paths. Restore/remove only exact
fixture paths. Verify local checksum/ACK/backend evidence and zero high-risk benign
outcomes. Retain the report and evidence; never launch malware or privilege exploits.

Acceptance also requires API/PostgreSQL, agent, launcher and native-helper tests;
Ruff format/check, strict mypy, native lint, migration verification, Compose and
whitespace checks. Kernel/systemd unsupported behavior is reported separately from
application defects. Document tests actually run, not merely required tests.

## Limits and future extension

No actor attribution, service-effective-state resolution, command inspection,
cross-event escalation, universal persistence coverage, tamper-proof hashes,
real-time filesystem capture or protection is claimed. A root attacker can defeat
local observations. Polling cannot observe every intermediate change; enabling a
collector does not make the existing process capture omniscient.

Future user/autostart adapters reuse the snapshot interface with explicit scope
identity. File-action attribution requires independent audit/eBPF evidence. Response
must use a separate authorized executor after Decision/Policy, not this collector.

The implementation must stop if sandbox enforcement, authenticated transport or
atomic journal/baseline admission requires weakening these guarantees. No privilege
is installed by approval of this document alone; installation retains explicit
end-user consent.
