# Exec provenance: recorded decisions

Collected2026-11-03 from this plan's execution ledger. Entries are chronological;
earlier unresolved gates remain historical and are superseded only by later
explicit approval/observed evidence. This is not permission to activate the daily
host or change rules/response semantics. Each ruling retains its rationale and
cost; no reviewer minor was deferred.

- R2: Ruling: version new metadata/384byte extension as2, require kernel_inode_superblock scope and checked s_magic; keep API-v1 bytes/semantics unchanged — avoids silently relabeling historical evidence — cost: native producer and future AGXR3/agent must use metadata2 while old320ABI stays unchanged.

- R2: Ruling: independent pre-exec held-FD mountinfo device + fstatfs magic oracle for controlled Btrfs/ext4, retain fstat device separately — corrects differing layers, not a relaxed assertion — cost: no blanket correspondence claim for untested overlay/container/mount races.

- R2 Final: Ruling: reviewer deferred AGXR3/agent/consent/CLI/deployment/main merge readiness — retain as pending, not implicit acceptance — cost: no end-to-end/runtime provenance until Tasks3..6 finish.

- R2 Final: Ruling: reviewer deferred Ubuntu native and genericFS correspondence — executor subsequently verified Ubuntu/ext4 with identical bytes; generic overlay/container/mount-race identity remains unsupported — cost: no every-filesystem identity claim.

- Task2: Ruling: retain repr(C) BpfLifecycleRecord exactly320bytes and return an ObservedLifecycleRecord wrapper from the enriched decoder/consumer — adding Option to that ABI struct contradicts the approved compatibility requirement — cost: Task3 consumes the wrapper, legacy callers remain unchanged.

- Task2: Ruling: stop at explicit native semantic gate rather than substitute another filesystem or accept mismatched identity — preserves reviewed contract — cost: remaining tasks wait for a clarified filesystem identity definition.

- Ruling: implement the user-requested Task1 slice without activating later components — the immediate handoff specifies API first — cost if wrong: native feature remains unavailable until later tasks finish, explicitly reported.

- Final: Ruling: Tasks2..6 reviewer set-aside remains pending, not accepted as implemented — this handoff is Task1 only — cost: no live kernel provenance until later tasks pass.

- Final: Ruling: executor verifies final documentation and full-suite output reviewer left in progress — observed408pass/1skip and scoped docs check — cost if wrong: stale handoff claims; final git/readback checks address this.

- Task 3: Ruling: preserve journal collision rejection, not silent changed-payload replay acceptance — spec preserves canonical journal integrity and current delivery semantics; local_store._insert_event already raises LocalStoreIntegrityError for same UUID/different payload, while API first-write-wins stays distinct — cost: changed replay is not ACKed and triggers existing retry/fallback rather than silently accepting conflicting evidence. No journal persistence semantics were changed.

- Task 3: Ruling: only AGXR3 initializes the selected collector before HELLO so startup status describes actual enriched/fallback outcome — legacy HELLO ordering and frames remain unchanged — cost: AGXR3 HELLO includes bounded initialization latency; existing startup timeout still applies. A fatal startup emits unavailable HELLO then FATAL, never active status.

- Task 3: Ruling: leave ordinary-service activation and independent receipt resolver to Task4 — configuration alone cannot grant a new privileged feature, and service.py now owns the realtime launch boundary rather than runner.py — cost: AEGISX_EXEC_PROVENANCE parses but does not activate capture until Task4 is complete. Internal explicit source opt-in is available for controlled transport tests only.

- Task 3: Ruling: extend the API read-only runtime consumer alongside agent schema3 — otherwise a valid new producer is rejected solely by schema number — cost: adds one bounded consumer module/test to Task3; no Event/API persistence, rules, scoring or Incident semantics change.

- Task 4: Ruling: place the new root-owned receipt under /var/lib/aegisx/consent/<invoking-uid>/exec-provenance-consent.json with root-controlled ancestry — the approved spec requires root-owned consent, unlike older user-owned lifecycle/credential state; privileged writes into user-controlled ancestor paths would create an avoidable rename/symlink security boundary — cost: provenance enable/disable needs its explicitly consented narrow privileged receipt operation; checks and agent remain unprivileged. No host directory is created during implementation.

- Task 4: Ruling: install proof must use R2 filesystem-aware held-FD/mountinfo/fstatfs oracle, not the brief's stale universal fstat-dev equality — approved R2 spec is binding and records the real Btrfs mismatch — cost: proof is bounded to independently provable filesystem context and must fail unavailable instead of guessing on unsupported filesystems.

- Task 4: Ruling: preserve explicit stop/lock/install/prove/manual-start lifecycle, not introduce automatic restart — existing credential installer behaves this way and the active worker holds LauncherState — cost: caller starts explicitly after success; no untested automatic restart or recovery of unsafe old code.

- Task 4: Ruling: native proof accepts only independently proven ext4/Btrfs oracle cases; no generic filesystem guessing — spec R2 keeps kernel context distinct from userspace fstat identity — cost: unsupported filesystems fail install proof even if the collector could potentially capture them, pending an independent oracle.

- Task 4: Ruling: do not change VM sudoers/group/security policy to manufacture CLI→sudo/PAM acceptance — lab account sudo -n -l is denied; administrative fixture operations and actual native proof are separate from OS-authenticated full installer acceptance — cost: that release gate remains unverified and must be reported, not silently counted pass. No daily-host activation or root Python.

- Task 5: Ruling: implement the CLI detail projection in operator/query.py as well as the plan's repository/types — current CLI show uses OperatorQueries.show directly, not EventRow serialization — cost: one additional bounded projection module/interface; existing list shapes/pagination/grouping remain unchanged.

- Task 5: Ruling: read and validate the complete stored JSON container for one exec Event, then emit only nested strict metadata — numeric SQL JSON scalar extraction can erase SQLite bool-versus-int evidence; source/type and full exec data must validate — cost: one original JSON object is read for an ID-bounded detail, never dumped to output. Invalid objects are omitted rather than inventing collector failure evidence.

- Task 5: Ruling: put the legacy-v1 unspecified/kernel-v2 identity warning beside the metadata object, not inside it — no silent evidence mutation or inferred identity_scope — cost: one fixed bounded display-note field on details; no schema/Event/Detection/score change.

- Task 6: Ruling: keep native acceptance evidence, migration fixtures and clean whole-suite validation in distinct dedicated databases — deliberately inverted migration-test check constraints cannot validate preexisting native rows — cost: extra isolated databases; no development DB or test assertion changes. Initial same-DB run4fail/147pass was stopped and retained; clean migrated suite486pass/1private credential-report skip.

- Task 6: Ruling: native load-fault artifact injects invalid optional ELF instead of claiming another kernel's absent-field BTF proof — exercises real libbpf open failure and pre-attach legacy selection without altering the release helper or production runtime switches — cost: this fault test is not independent proof of every unsupported-kernel relocation path. Late read EFAULT separately proves unknown/no partial scalars. All8 distro/fault/credential combinations pass. Separate Cargo targets required after shared-target stale-byte collision was detected by SHA before native execution.

- Final: Ruling: OS-authenticated product installation remains a release gate, not a code defect or reason to edit sudoers/groups — sudo -n refusal alone is not exact policy proof — cost: no whole-foundation/installation-ready claim until a suitable authorized workflow is independently observed.

- Final: Ruling: native/external acceptance is executor-observed, not independently rerun by reviewer — reviewer inspected fixtures/reports and unprivileged tests; artifacts record exact controlled proof — cost: do not claim two independent privileged/native acceptances.

- Final: Ruling: generic filesystem/absent-field fallback remains bounded by approved R2 proof — invalid optional-ELF fault is not every kernel relocation proof — cost: other filesystem/kernel compatibility remains unverified.

- Final: Ruling: script origin, FD/zero-link threat inference, full chains and content trust remain outside evidence contract — no rules/response authority may be derived here — cost: metadata alone cannot identify malware or justify blocking.

- Final: Ruling: backend negotiation remains deferred — exact controlled readback is required independently of consent/native readiness — cost: an older backend may not preserve new evidence and is not automatically certified.

- Final: Ruling: exception rollback tests do not establish whole-install crash/power-loss atomicity or hostile-root resistance — no concrete new failure shown, preserve explicit limit — cost: do not certify those recovery/security guarantees from this foundation.

- Final: Ruling: out-of-bound encoder callers and malformed out-of-band stored identity were not established as reachable new failures — normal producer/API validation plus strict detail projection remain the boundary — cost: direct administrative DB corruption is not retroactively reconstructed as trustworthy evidence.

- Final: Ruling: unchanged legacy empty-filename/lifecycle/credential installer behavior is not redesigned in this patch — preserve approved scope and report limits — cost: those historical limitations remain rather than being silently called repaired.

- Final: Ruling: documentation checklist wording is not a material runtime defect — keep release gates visibly incomplete — cost: no broad completion claim from checkbox counts.

- Task 6: explicit user approval 2026-11-03 "oke được" authorizes a separate administrator account only in the disposable installer VM. Ruling: satisfy the pending real sudo/PAM gate on a new writable overlay, standard password-authenticated wheel membership and temporary private credentials — no host/user-lab privilege changes or product helper capability increase; this narrow explicit authorization supersedes the earlier no-VM-policy-change gate for this fixture only — cost: account/password/grant must be locked/revoked and test artifacts cleaned before shutdown; do not count guest setup as product behavior or daily-host readiness.

- Final: Ruling: preserve unique private native acceptance evidence outside the worktree after completion rather than irreversibly deleting logs/artifacts — archive the exact plan workspace under the owned lab directory after all tests finish, with no credentials left — cost: local disk usage; evidence remains recoverable and is not committed or mistaken for a remote release artifact.

