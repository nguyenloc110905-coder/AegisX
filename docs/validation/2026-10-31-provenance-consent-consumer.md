# Task4 — independent consent consumer, not installer acceptance

This is a bounded part of Task4 on `feature/exec-file-provenance`, after187c09e.
Task4 is not complete. The ordinary service forwards the opt-in only after this
consumer succeeds; no install/enable command or receipt was activated by this work.
Installer, native proof and rollback acceptance remain pending.

## Implemented boundary

`realtime/install_state.py` exposes `resolve_provenance_capture(settings)`.
The independent flag and non-off realtime mode are necessary, not sufficient.
Consent is read from the fixed per-real-UID path
`/var/lib/aegisx/consent/<uid>/exec-provenance-consent.json`. User state-directory
overrides cannot redirect authorization. The future installer must create this
root-controlled directory and root-owned, user-readable receipt under explicit
consent. No directory or receipt was installed on the daily host in this work.

The reader checks root-owned, non-symlink, non-group/world-writable ancestry and
opens final files with CLOEXEC/NOFOLLOW/NONBLOCK. Descriptor metadata must prove
a root-owned regular file without writable/set-ID bits. Nonregular receipts
(including FIFO) fail without blocking. Receipt reads are bounded to4096bytes;
duplicate JSON fields are ambiguous and refused, not interpreted last-value-wins.
Strict receipt schema requires feature `exec_file_provenance`, version1, aware
timestamp, absolute matching helper path and an exact SHA256. Credential and
lifecycle consent are not substitutes.

The opened helper must be executable by the invoking user and have exactly
CAP_BPF,CAP_PERFMON with the existing validated xattr encoding/root namespace.
The hash is computed from that opened descriptor. Missing files, unsafe paths,
schema errors, changed helper bytes, wrong capabilities and OS errors return
false; they do not enable a fallback authorization or mutate configuration.

## Verification scope

35 focused tests cover all four credential/provenance flag combinations; missing,
stale, malformed and duplicate-key receipts; ownership/modes; helper replacement;
capability ceiling; symlink files/ancestors; nonexecutable/set-ID helpers;
oversized/FIFO receipts; fixed UID-scoped location; and repeated refusal without
descriptor leaks. Actual service-boundary tests exercise both valid and missing
consent without executing a privileged helper. Initial RED26 missing-consumer
failures, RED3 unsafe helper mode failures, RED1 duplicate-key acceptance and
RED2 missing service forwarding were observed before fixes.

Root ownership/capability xattrs and the normally protected ancestor are attested
by narrow test doubles on disposable files. Opens, hashes, JSON, modes, symlinks,
FIFO behavior and close behavior run for real. This is **not** a claim of native
privileged receipt installation or VM acceptance. Production checks were not
weakened to permit the fixture's world-writable temporary-directory ancestor.

Final whole-agent run:401passed/1authorized-native-VM skip. Ruff check/format,
strict mypy31source files and whitespace checks pass. No native acceptance is
inferred from the ordinary suite's skipped test or metadata boundary doubles.
No API/rule/score/Incident changes, elevated host command, helper replacement,
service restart, consent write, production DB write or main integration occurred.

## Pending Task4 work

Transactional root-owned receipt installation/removal, independent consent CLI,
configuration/receipt/helper rollback fault injection, ordinary-user native proof
using the approved R2 filesystem-aware oracle and packaging/manual. Service
consumption is wired and tested, but receipt creation is not available yet.
Native readiness must remain separate from backend persistence proof.
