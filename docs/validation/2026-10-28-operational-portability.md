# Credential foundation — operational and portability follow-up

Date: 2026-10-28. Scope: approved sequential verification after the original
credential foundation handoff. This is not malware efficacy certification.

## Database repair

Separate branch `fix/schema-constraint-alignment` adds migration0008. Historical
0007 stays unchanged. Two doubled constraint names are renamed in place, preserving
Events, Detections, identities, check predicates and evidence links. Already-canonical
names are accepted. Missing, ambiguous, wrong-type, unvalidated or nonstandard
predicate constraints abort transactionally for operator review. Lock timeout5s;
statement timeout30s. Downgrade reverses names, not data.

Fresh independent review found name-only lookup could accept an unrelated UNIQUE
constraint. A real PostgreSQL RED test reproduced this; one correction pass added
type/validation/predicate checks and twelve bidirectional regressions. Full narrow
branch API/PostgreSQL264passed. Final migration tests are17cases, including rollback
after the first rename, negative-value rejection, linked evidence preservation and
lock contention. Current/heads/check reach0008 with no model drift. A mistakenly
overlapping destructive test run is excluded; final runs used a new dedicated DB
sequentially. No migration has been applied to the daily-host database in this work.

## Fedora installed-stack acceptance

Authorized disposable Fedora44, kernel6.19.10-300.fc44.x86_64, ordinary UID1000.
No shared host directory, production credentials or daily-host service mutation.
Guest root administration temporarily enabled stock wheel membership and a random
guest-only PAM password for the ordinary test account; no sudoers changes and no
root Python. Exact prior shadow value and original groups were restored afterward.

- Real interactive `credentials-enable --yes` passed sudo/PAM, native lifecycle
  and credential proofs, hash/capability validation and both consent receipts.
  Helper privileges remain exactly CAP_BPF,CAP_PERFMON.
- Fresh full-source `scripts/install-aegisx --yes` installed the editable launcher,
  prepared ordinary-user API/agent environments and enabled the user service.
  Rootless Podman/Compose pulled PostgreSQL17, initialized the volume, applied
  migrations and started API/agent. First status during startup was not treated as
  readiness. Later status reported reachable DB and accepted telemetry.
- Stop, explicit credential enable, and start produced fresh status:
  `Enhanced realtime healthy`, `credentials active`, reported lost0, last delivery
  succeeded. One snapshot had607Events/25low matches/zero Candidates/Incidents.
  Legitimate sudo/system activity can match the low/10 EUID-zero rule; that is not
  evidence of exploitation and did not automatically promote an Incident.
- A test-only ordinary-Python harness injected one OSError at credential receipt
  replacement, after real privileged staging/proofs/activation. Failure returned1;
  exact .env bytes/mode, both receipt bytes/modes and original root helper inode
  were restored. No staging/backup remained; installed consent still validated.
  Root operations and file capabilities were real, not mocked. This does not prove
  atomic recovery after power loss, SIGKILL or every interruption boundary.
- `credentials-disable --yes` retained lifecycle consent/helper. After start,
  lifecycle realtime remained healthy. Credential-off uses legacy protocol1, so
  runtime credential state is reported unknown rather than falsely active.
- `service-uninstall --yes` stopped/removed the user unit and preserved journal,
  identity, receipts and evidence. The journal snapshot contained1235Events,
  including114credential Events,135pending and1100acknowledged, no quarantine/gaps.
  Pending evidence was not erased to make shutdown appear drained.
- `realtime-disable --yes` removed the guest helper while preserving evidence.
  Test-account wheel/password/linger changes were restored; guest powered off.
  Boot/login persistence is configured but an actual reboot/logout was not tested.

An initial PAM attempt failed because the test harness incorrectly quoted its
generated password hash. Correct quoting restored the intended guest-only hash;
the real installer was rerun and passed. No product authorization bypass was added.

## Second distro / kernel

Ubuntu24.04 x86_64 official cloud image build20261017, kernel6.8.0-147-generic.
Image SHA256 `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`.
The detached checksum signature was verified against the full published Canonical
UEC signing fingerprint D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81, then image bytes
matched the authenticated checksum. Sources: [image](https://cloud-images.ubuntu.com/releases/noble/release/),
[Canonical verification instructions](https://ubuntu.com/docs/public-images/public-images-how-to/verify-image-checksum/).

Same helper bytes as Fedora, SHA256
`2a95b8f0a1b9dcf12c7ed684b265f5333e35cfba7c6c82705ae03b61bed6f6c1`;
no rebuild, CAP_SYS_ADMIN or root Python. Dedicated overlay, ordinary-user QEMU/KVM,
loopback-only SSH, no host share. AppArmor unprivileged-userns restriction remained1.

- Unchanged v1 lifecycle proof passed128processes, helper CPU0.000s sample/RSS5140KiB,
  including forced termination of its own test helper. Not total kernel BPF cost.
- Ordinary-user credential installation support proof passed isolated userns
  observation without host-root gain; no security setting was disabled.
- Fixed guest-root fixture + ordinary-user v2 receiver captured five expected
  credential transitions in the normal case, including nonleader task; denied gain,
  no-op and capability-only changes did not invent scalar transitions.
- Extended namespace/nonleader-exec/leader-exit case passed10credential records,
  produced=consumed10, lost0/capture_errors0, post-attach capabilities dropped.
- This is native helper portability evidence, NOT a full Ubuntu installer,
  PostgreSQL/SQLite pipeline, overload matrix or every-kernel compatibility claim.
  All native helpers stopped; file capabilities removed and guest powered off.

Private evidence: `~/.local/state/aegisx-lab/ubuntu-2404-20261028/extended-native.json`.
Fedora prior complete native matrix/pipeline remains in the linked original report.

The separate main-checkout release build produced a different artifact hash;
reproducible builds are not claimed:
`5df806636d69b602cc80bfd8c1b30ec6e7fbb51262d2b6ebb0adf1b411c3ebb5`.
That exact binary was installed only in Ubuntu VM and independently passed v1
128process proof, ordinary-user credential support and the extended10record case,
produced=consumed10/lost0/errors0/capabilities dropped. Private summary is
`~/.local/state/aegisx-lab/ubuntu-2404-20261028/final-artifact-proof.json`.
Guest helper capabilities were removed again and guest powered off.

## Combined verification

After merging the narrow DB fix into credential foundation: API/PostgreSQL304passed,
one read-only native-report audit passed separately (305total;46integration cases).
Agent288passed/one native opt-in skipped in ordinary host suite; native pipeline
had passed separately in the authorized Fedora guest before this DB-only merge.
Launcher166passed; Rust29passed, clippy/fmt; all project Ruff check/format and strict
mypy (60API/30agent/13launcher source files) passed. Podman Compose config and
foundation check passed. Final main-tree integration verification is recorded in
progress after integration, not inferred from branch results.

Main-tree API305passed (including the native audit), agent288/one native opt-in
skip and launcher166passed. A Rust test then exposed its own join-before-final-ACK
circular wait; only cfg(test) was corrected in a separate branch. Independent
review rejected invalid duplicate-ACK stress input; the protocol remains strict.
Final Rust29/clippy/fmt and25 repeated duplex tests pass; temporarily removing
production send-time ACK draining still makes the test fail. The mutation was
restored. This correction changes neither deployed helper nor release semantics.

## Remaining limits

No aarch64/every-kernel certification, Ubuntu full-stack installer/rollback acceptance,
power-loss installer recovery or reboot/logout acceptance. Storage failure plus
agent death can lose the single RAM-only pending record; finite rings/queues expose
coverage gaps rather than claim losslessness. Capturing a credential change does
not prove authorization, exploit identity or malware. No automatic blocking,
response actions, AI, notifications or UI were added. Daily-host helper privileges,
consent, active service and database remain unchanged by these VM checks.

Read-only daily-host status after integration still reported enhanced realtime
healthy/lost0/successful delivery, with credentials unknown from the unchanged
legacy helper. Its trailing24h summary had14014low EXEC_FD_PATH matches at the
08:49UTC snapshot. Ten sampled matches include /dev/fd and /proc/self/fd paths,
both UID0 and1000; this sample does not establish authorization or real executable
provenance. Signal quality/context is therefore a concrete next priority, not an
excuse to block all FD execution or silently delete evidence. No allowlist,
suppression, attribution or response-policy change was made during this acceptance.
