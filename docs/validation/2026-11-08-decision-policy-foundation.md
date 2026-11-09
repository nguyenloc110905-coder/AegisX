# Decision / Policy foundation verification — 2026-11-08

Scope: the approved non-executing slice on `feature/decision-policy-foundation`.
No merge, push, installation, daily database migration, helper permission change or host
activation was performed. Existing user edits in the main checkout are outside this work.

## Delivered boundary

```text
committed Event → Detection → CorrelationCandidate → Incident (unchanged 6A)
    → bounded consistent evidence snapshot
    → explicit policy identity/version + pure deterministic evaluation
    → unique, append-only DecisionEvaluation + relational evidence references
    → CLI explanation / stored-result inspection
    → STOP (no approval or response execution)
```

The only default policy is `HUMAN_REVIEW_ONLY` version 1. Active valid cases require
manual review; resolved/benign/false-positive cases justify no security action. Unknown
policy is an audited BLOCKED result, not a fabricated resolved artifact. Missing, malformed,
cross-device or over-limit evidence fails closed. CONFIRMED_THREAT does not authorize action.
Risk remains a heuristic, not a malware probability. Every result says
`execution_supported=false`.

Snapshot loading accepts at most 1000 total Event/Detection/Candidate references and uses
bounded scalar projections, not raw Event data/metadata. A canonical identity includes
assessment, exact membership and projected immutable facts, explicit policy/configuration,
registry and input/evaluator versions. Wall-clock evaluation time is excluded. Identical
input reuses its audit; changed input creates a new one without rewriting history.

The service uses independent PostgreSQL REPEATABLE READ transactions. Eligible serialization
and exact evaluation-key uniqueness conflicts get at most two retries after the first
attempt. Other DB failures do not retry blindly. No success receipt precedes COMMIT; an
ambiguous post-COMMIT failure can leave an audit row, safely reused on explicit retry.
Authoritative evidence is never part of this audit transaction. Migration
`0009_decision_foundation` adds evaluations and three RESTRICT evidence link tables.

Commands (require an installed matching launcher and prepared API/database environment):

```text
aegisx decision evaluate INCIDENT_UUID --policy HUMAN_REVIEW_ONLY --policy-version 1 [--json]
aegisx decision show DECISION_UUID [--json]
```

Evaluate writes/reuses audit; show is database-enforced READ ONLY inspection. Neither starts
the stack, synchronizes dependencies, requests sudo, changes Incident workflow or executes
an action. Local UID text is diagnostic, not approval authentication. Ordinary matching
real/effective UID is required; root/setuid use is refused. JSON/text/errors escape terminal
controls; unknown or misplaced commands cannot echo hostile trailing tokens.

## Verification evidence

Tests imported this worktree's source using `PYTHONPATH=src` from each package directory,
with existing interpreters under `.worktrees/detection-v1-vm/<package>/.venv/bin/python`.
`DATABASE_URL` and `AEGISX_DATABASE_URL` were unset for tests. PostgreSQL tests used only the
disposable `aegisx_decision_20261108` database on the bounded 160 MiB lab container at
`127.0.0.1:55441`; neither daily port 5432 nor native-evidence databases were used.

| Check | Observed result |
| --- | --- |
| Full API + real PostgreSQL, with `-W error::pytest.PytestUnhandledThreadExceptionWarning` | 714 passed, 1 explicit native-report skip, no warnings; 156.19 s |
| Full agent | 418 passed, 5 explicit native-VM opt-in skips |
| Full launcher after review fix | 266 passed, 1 explicit native installer skip |
| Ruff check + format, all three packages | Passed |
| Strict mypy | API 74, agent 31, launcher 15 source files; passed |
| Alembic current / heads / check | Single current/head `0009_decision_foundation`; no schema diff |
| Dedicated migration round trips | 0008 ↔ 0009; unchanged exact 6A fixture rows/links/transitions |
| Docker and Podman Compose example config | Both passed; no service startup |
| Foundation + scoped Git whitespace | Passed |

Coverage includes threshold boundaries and conflicts, malformed input, unknown policy,
consistent snapshots, 1000/1001 limits before full fact loading, cross-device/broken chains,
membership changes without Incident.version changes, concurrent identical evaluations,
eligible/ineligible retries and exhaustion, COMMIT/after-COMMIT failures, exact linked audit
readback and RESTRICT deletion. Observed SQL/readback proves authoritative evidence unchanged.

CLI tests use real argparse/service/PostgreSQL boundaries. `SHOW transaction_read_only`
returns `on` inside show's SELECT transactions; an injected real UPDATE there is refused by
PostgreSQL, with unchanged audit/evidence and a sanitized non-success CLI result. Repeated
evaluation yields one UUID/row; showing a stored BLOCKED result does not reevaluate it.

The final lab readback found zero decision evaluations and zero `test_decision_*` fault
functions, triggers or sequences. No daily Incident or production promotion policy was
invented to demonstrate a recommendation. No native capture, VM attack or blocking test was
run or claimed for this non-executing slice.

## Failures found and addressed during implementation

- Initial Task2 RED setup leaked its own committed disposable fixture on import failure.
  Two cleanup regressions reproduced this; finally-protected cleanup fixed it. Only the
  exact owned orphan was removed from the disposable database before a clean full rerun.
- SQL CHECK NULL truth semantics initially accepted a missing policy and missing unresolved
  marker. A failing PostgreSQL regression preceded the explicit non-null marker check.
- Full CLI collection exposed duplicate unpackaged test module names. A Decision test
  package marker resolved that collision without global import-mode changes.
- Task4 review reproduced raw ESC/bidi output for lifecycle-prefixed Decision arguments.
  Five regression failures preceded refusal before stock argparse; focused 36 and full
  launcher 266 tests passed afterward. API source was unchanged by this fix.
- An earlier full Task3 run emitted one aiosqlite worker/closed-event-loop warning. Its
  originating connection was not established. The surfaced test passed alone with warnings
  elevated, and final full API warning-as-error validation did not reproduce it. This is
  disclosed intermittent test-resource debt, **not a claimed fix or proven attribution**.

## Rulings made during execution

1. Normalize task-heading whitespace for the supplied brief parser. No semantics change;
   cost if wrong: documentation/parser adjustment only.
2. Expose read-only `DecisionEngine.registry` and `DecisionPolicyRegistry.digest` for the
   service boundary. Cost if wrong: internal API adjustment, no extra authority.
3. Reuse existing interpreters with current-package `PYTHONPATH=src` to avoid stale installed
   source/dependency churn. Cost if wrong: invalid test evidence, so exact imports/cwds matter.
4. Use one dedicated lab database, never daily/native evidence databases. Cost if wrong:
   fixture/migration damage, avoided by the explicit test URL and scoped ownership.
5. Permit controller commits after verification if worker authority requires it; review the
   complete recorded BASE..HEAD, not only the final commit. Workers ultimately committed
   their own tasks. Cost if wrong: omitted changes in review, guarded by recorded ranges.
6. Hash bounded projected facts used by this evaluation, not unused raw telemetry. Future
   content-sensitive policies must explicitly add/version their projections. Cost if wrong:
   a new digest/evaluator version and reevaluation, not a silent content-sensitive claim.
7. Do not add database mutation triggers: immutability is append-only service behavior,
   frozen contracts and RESTRICT links, not tamper-proof storage against DB administrators.
   Cost if stronger protection is needed: separately reviewed DB-role/audit hardening.

## Limits and handoff

Approval identity/authentication, an executor, response policies, block/isolation, AI, UI,
notifications and remote approval are absent. Default production promotion policies remain
unchanged; zero production Incidents is expected for low-context Candidates. Raw unused
payload changes are not content-sensitive reevaluation. Nested Candidate membership work is
bounded but can be quadratic; reference caps are not arbitrary JSON-byte quotas. Audit has
no new automatic expiry and is not administrator-tamper-proof.

Task1–4 reviews accepted their scoped implementations, including the launcher fix's scoped
re-review. Broad final review accepted `90d6ddfe949c7830740ecd503770ca83433f8024` for this
non-executing foundation: no Critical/Important finding; the unassigned intermittent
aiosqlite warning remains a non-blocking minor. The reviewer also checked existing Incident,
retention and launcher boundaries. Approval/executor, native attack efficacy, administrator
tamper resistance and high-limit throughput/SLA were explicitly not certified.

Controller verification independently repeated the final suites on that same source:
714 API/PostgreSQL passed/1 skip in 166.09 s, no warning under warning-as-error; agent418/5;
launcher266/1; all three static suites, Alembic current/heads/check, both Compose configurations,
foundation, CLI help and whole-range whitespace passed. These are the November8 verification
runs, not newly claimed November9 captures. November9 handoff changes are documentation only.
The lab container is stopped with its database retained. Nothing is merged, pushed or
activated on the daily host. Integration remains the user's choice.

Read in order: [contract and CLI](../decision-policy.md),
`apps/api/src/aegisx_api/decision/types.py`, `policy.py`, `registry.py`, `engine.py`,
`snapshot.py`, `models/decision.py`, `services/decision.py`, `decision/cli.py`, migration 0009,
then `tests/decision/` and `tests/integration/test_postgres_decision*.py`.
