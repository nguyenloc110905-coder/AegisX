# Decision / Policy foundation

This branch adds deterministic recommendations and an evidence-linked PostgreSQL audit.
It does not implement approval, an executor, endpoint blocking or protection. It has not been
installed or activated on the daily host by this work. The selected future direction is local
approval by the installer account; authentication for that approval is a separate design gate.

```bash
aegisx incidents --json
aegisx decision evaluate INCIDENT_UUID --policy HUMAN_REVIEW_ONLY --policy-version 1
aegisx decision evaluate INCIDENT_UUID --policy HUMAN_REVIEW_ONLY --policy-version 1 --json
aegisx decision show DECISION_UUID
aegisx decision show DECISION_UUID --json
```

These commands use the prepared API environment and database. They do not start services or
install dependencies. Run as an ordinary account with matching real/effective UID; effective
UID0 and mismatched identities are refused. Local UID audit text is diagnostic context, not
authenticated approval. There are no `approve`, `execute`, action flags or approval prompts.

`evaluate` explicitly commits a new `DecisionEvaluation`, or reuses one with exactly the same
canonical input/policy/registry/evaluator identity. The audit records bounded assessment facts,
the policy artifact and reasons, and exact Event/Detection/Candidate references with digests.
It never changes evidence, Incident status/disposition or the accepted 6A promotion mechanism.
`show` reads the stored result and links without evaluating again. Its PostgreSQL transaction
is REPEATABLE READ and READ ONLY; the database refuses attempted writes in that transaction.
The existing operator CLI remains read-only and uses its existing separate entrypoint.

Only `HUMAN_REVIEW_ONLY` version 1 is registered. Active valid Incidents recommend
`HUMAN_REVIEW` / `MANUAL_REVIEW`. Resolved or BENIGN/FALSE_POSITIVE cases recommend
`NO_SECURITY_ACTION` / `NONE`. Unknown policy produces an audited `BLOCKED` / `NONE` result
and a nonzero evaluate exit. Showing a stored BLOCKED decision succeeds as inspection.
`CONFIRMED_THREAT` still grants no permission to act. Every result has
`execution_supported=false`. Risk is heuristic, not a malware probability; empty results
do not establish endpoint safety or coverage.

Zero production Incidents is expected when existing low-confidence context Candidates have
no approved production promotion policy. Inspect `aegisx candidates`, `aegisx detections`
and `aegisx show` for the evidence that exists. Do not fabricate a daily Incident or add a
promotion policy to demonstrate this command. Automated examples use disposable test cases.

## Audit identity and bounds

Independent PostgreSQL transactions load a consistent snapshot after evidence was committed.
The total evidence-reference cap is 1000 across all three kinds; excess is rejected before
materializing the full graph. Identity includes membership and consumed facts, assessment,
requested/resolved policy configuration, registry and evaluator versions; Incident.version
alone is insufficient. Changed input creates a new audit row and preserves the old one.
Eligible serialization or exact-key concurrent-insert conflicts retry the whole transaction
at most twice after the initial attempt. Other database failures do not retry blindly.

Relationships use RESTRICT; there is no automatic audit expiry, historical rescore, retention
change or evidence backfill. Append-only service behavior, detached readback and frozen result
contracts are not tamper-proof storage against a database administrator or external writer.
No full raw telemetry, credentials or command lines are copied into the decision explanation.

## Output and exit contract

JSON is one object, with `version: 1`, `kind: "decision"`, `command`, `evaluation_id`,
`incident_id`, `device_id`, observed `incident_version`, UTC `created_at`, `requested_policy`,
nullable `resolved_policy`, `policy_snapshot`, `policy_digest`, `unresolved_reason`,
`registry_digest`, `evaluator_version`, `input_format_version`, `input_digest`, `evaluation_key`,
`outcome`, `recommended_action`, `reason_codes`, `reasons`, `supporting_facts`,
`benign_alternatives`, `missing_evidence`, `assessment`, `evidence_refs`, diagnostic
`actor_context`, and `execution_supported: false`. Policy references contain `policy_id` and
`policy_version`. Each evidence reference contains `kind`, `id`, `device_id`, `fact_digest`.
Only evaluate adds `reused`; show does not imply an evaluation occurred. UUIDs are strings;
timestamps normalize to UTC with six fractional digits and `Z`. Output is explicitly projected,
not ORM internals. JSON escapes control/non-ASCII characters; text escapes terminal controls.

Text separates stored evidence facts, Incident assessment, heuristic risk/confidence, policy
reasons, alternatives/missing evidence and manual review. It never reports successful execution.

| Exit | Meaning |
| --- | --- |
| 0 | Evaluation committed/reused with a non-BLOCKED recommendation, or stored decision shown |
| 1 | Database/configured persistence unavailable, timeout, or bounded conflict retry exhaustion |
| 2 | Invalid command/arguments or refused local UID context |
| 3 | Audited BLOCKED evaluation, or invalid engine/input/stored-result domain contract |
| 4 | Existing Incident/decision UUID not found |
| 130 | Interrupted |

Failure JSON includes `version`, `kind`, fixed `error`/`message`, and
`execution_supported: false`; it does not echo hostile tokens, SQL, DSNs or driver errors.
A failure after COMMIT/readback can leave a committed audit row. A later explicit evaluation
reuses that key safely; failure output does not claim no audit exists.

Source: `apps/api/src/aegisx_api/decision/`, `services/decision.py`, `models/decision.py`,
Alembic `0009_decision_foundation`, and `tools/launcher/src/aegisx_launcher/decision.py`.
The CLI's real PostgreSQL fixture tests verify one-row reuse, exact links, authoritative
evidence preservation and actual database-enforced READ ONLY inspection. Native capture,
daily-host activation and authenticated approval/execution are outside this foundation.
