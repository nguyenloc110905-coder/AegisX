# Zero-link executed file detection

User direction: implement detection upgrades without routine design questions;
one testable slice at a time. This bounded design is an engineering choice under
that direction, not approval of automatic response or a malware verdict.

## Approaches and decision

- More path patterns are cheap but do not establish the executed object's state.
- A new file scanner adds permissions and lifecycle work before using existing
  evidence. Defer until a specific detection needs it.
- **Chosen:** use existing kernel-backed v2 exec file context. No new privilege,
  collector, network request or file-content access. This is the first small
  detection delivery, not the entire Detection v1 program.

## Exact contract

`EXEC_ZERO_LINK_FILE` evaluates only `process.exec_observed` from `process_ebpf`.
Require a complete valid exec envelope with kernel process identity and strict
v2 provenance: available, scope final_bprm_file, identity_scope
kernel_inode_superblock, POSIX regular-file type 32768, and link_count exactly 0.
Revalidate supplied data; reject bool/string/float scalar coercions. Historical
v1 remains untouched and never gains this rule. Unknown, unavailable, omitted,
null, malformed, nonregular and positive-link evidence yield no match.

HTTP validation must reject malformed v2 raw identity/UID/PID/PPID integer types
and nontext/untyped execution timestamps before normalization can erase them.
This is v2-only input tightening, not a change to historical v1/no-provenance
semantics. Normal UUID/time parsing and independently strict metadata remain.

No path pattern is required: the name used for exec is not object identity.
The inode can belong to an anonymous file or a formerly linked file; link_count0
does not prove deletion, memfd, maliciousness or root compromise. With scripts,
the observation can identify the final interpreter, not the original script.

Result: category execution, severity low, contribution10; reason states the
observed zero-link regular final file, PID, benign alternatives and uncertainty.
Evidence references exactly the source Event UUID. No automatic Candidate,
Incident, response or threat attribution. Existing independent rule contributions
are unchanged; overlapping matches do not establish independent threat proofs.

## Persistence and tests

Register in the existing engine; existing transactional Detection persistence and
UUID-first-write replay semantics apply. No schema/migration, backfill, historical
rescore or whole-device score is added. Test positive and boundary fixtures,
missing/wrong source/type/identity, malformed metadata, v1, benign linked execution,
and legitimate zero-link execution remaining low. HTTP/PostgreSQL tests must prove
one persisted new Detection on replay and zero Candidates/Incidents.

## Native acceptance

Prepare an isolated VM and explicit provenance opt-in. Execute an owned copy of
`/usr/bin/true` via a held FD after unlink, plus the linked control. Verify raw
v2 metadata and the new Detection through the actual journal/API/CLI pipeline.
No malware, exploit, root elevation, system file deletion or external target.
Missing metadata or capture loss is an inconclusive capture result, not a rule
pass. Native Ubuntu acceptance was observed November4 and stored evidence rechecked November6:
[integration evidence and limitations](../../validation/2026-11-06-zero-link-integration.md).
