# Exec/credential sequence verification

Date2026-11-03; branch `feature/exec-credential-sequence`, base main7e1d6b8.
Implementation a4b7c46/9a4cd5a; independent of the native-pending zero-link branch.
No main merge/push, installed-host or guest activation is implied.

Update2026-11-04: the [combined-candidate VM run](2026-11-04-low-memory-vm-results.md)
now has native FDexec→leader-regain proof, exact2Event/2Detection links and benign
nonleader/namespace controls. This does not close sustained-load/PID-reuse gates;
a constrained realtime reconciliation timeout remains open. The original
automated-only checkpoint below is retained for chronology.

## Delivery

Existing temp/FD exec Detection followed by leader EUID-zero Detection; exact
device/boot/PID/start identity and integer kernel **entry** ordering within the
configured window. Low confidence/score20, exact two Event/Detection associations,
own neutral reason, one immutable Candidate per incarnation. No listener behavior,
Incident policy, privilege, collector, migration or response change.

Both offline arrival orders work.32identities/128rows bound materialized evidence;
excess refuses the entire correlation savepoint (including listener work) while
authoritative facts commit and bounded logs expose failure. These are not hard
database scan/CPU/latency bounds. Duplicate-only replay does not repair a missing
Candidate; no reconciliation worker was added.

## Executed verification

- Pure RED5positive failures/19negative passes before strategy, GREEN36correlation
  tests after implementation.
- HTTP RED7failures/4negative passes/11dedicated-PostgreSQL skips before wiring.
  Final focused HTTP/SQLite/PostgreSQL **28passed**, covering both arrival orders,
  replay/immutable references, boot/PID reuse/nonleader rejection,32/33identity and
  128/129row limits, entry versus late completion, clock changes and failure
  preservation.128/129stored rows are tested across valid<=100Event HTTP batches.
- Final fresh-worktree `AEGISX_TEST_POSTGRES_URL=... uv run --project apps/api
  pytest apps/api/tests -q`: **538passed,1private credential-native-report skip**.
  Dedicated disposable PostgreSQL DB; development data untouched.
- `make agent-test launcher-test`: **407passed/5native skips**, **255passed/1native
  installer skip**. Native skips are not native passes.
- Ruff check/format and strict mypy65API/31agent/14launcher source files pass;
  foundation, Podman Compose validation, branch whitespace and Alembic0008current/
  heads pass. Full API suite includes migration round-trip checks.
- No native helper source changed; no fresh Rust build or real attack/capture
  proof claimed. Test container stopped after verification.

## Review and deferred Minor

Independent read-only whole-branch review: Critical0/Important0/Minor1. Reviewer
ran36pure tests and whitespace; inspected loader, ordering, exact identity,
source references, anchoring, savepoint, per-strategy reason and no new promotion.

Deferred Minor: historical-only regression uses exec900s, outside the old pair's
lookup window. It does not directly test an old pair still loaded alongside an
ineligible4sanchor. Static review found current opposite-kind anchoring correct;
stronger regression coverage is deferred, not a confirmed runtime defect.

Reviewer did not independently run full PostgreSQL, native VM, deployment,
attack coverage or performance. Implementer separately ran PostgreSQL above;
new native VM and performance acceptance remain pending. No second review loop.

## Decisions and costs

- Start from main, reuse existing temp/FD evidence. Zero-link-only execution does
  not trigger this independent slice.
- Temporal co-observation is not active-file continuity, causal linkage or proof
  of unauthorized escalation. Intervening exec, benign privileged workflows and
  capture gaps are possible; low confidence is deliberate.
- Earliest eligible pair containing new evidence wins among visible data. First
  persistence is immutable; differing arrival histories can retain different
  valid pairs, and later timeline detail is intentionally lost.
- Lookup caps protect materialization; they do not certify query CPU/latency.

## Inspect after approved VM installation

Use matching candidate API/code and separately consented realtime/credential
capture. Receipt status alone does not establish capture. Then inspect:

```bash
aegisx status
aegisx credentials-status
aegisx candidates --limit 20 --json
aegisx show candidate CANDIDATE_UUID --json
aegisx show event EVENT_UUID --json
```

Replace placeholders with returned IDs. Verify both Events/Detections, canonical
identity, kernel ordering and low20 reason. No Candidate is expected from one
member alone, nonleader changes or UID0 alone. Do not create setuid fixtures,
change sudo policy or run exploits to force a positive. A scoped native recipe
requires the user's new VM; native capture and attack coverage remain pending.
