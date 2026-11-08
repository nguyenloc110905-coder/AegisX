# Human-confirmed CLI response: Decision / Policy first

Independent builder check: no material planning gaps beyond the declared design-review choices.
The user subsequently selected local approval after the plain-language explanation. This is not
approval of a privileged executor or remote authorization.

Status: **first non-executing slice approved for implementation November8** after the plain-language
explanation and explicit continuation. Approval/executor remain separate unapproved stages.
User selected CLI explanations and
recommendations with human confirmation before execution. This does not approve automatic
blocking, a privileged executor, remote administration or changes to accepted6A semantics.

## Approach and delivery order

Two approaches were presented: human-confirmed CLI workflow or automatic blocking. The user
selected the former. The engineering proposal below separates decision, approval and execution;
its persistence/security details still require design approval.

1. **Decision / Policy foundation:** explicit deterministic recommendation, immutable explanation
   and evidence snapshot, CLI evaluation/inspection, idempotent audit. No execution.
2. **Approval foundation:** authenticated local operator, explicit approval/denial bound to an
   exact fresh decision and target. Design/accept this security boundary before exposing it.
3. **One guarded response action:** separately design and verify in the disposable VM, including
   stale targets, PID reuse, failure/recovery and scope limits. No implicit approval of kill/block.

Skipping straight from a low rule match to kill is rejected: legitimate zero-link execution and
normal listeners are demonstrated benign cases. A confirmation prompt alone is not authorization.
An explanation-only extension with no decision identity/audit is also insufficient for later
execution; existing `show`/`fd-summary` already cover read-only evidence inspection.

## Existing architecture findings that constrain the design

Pipeline stays Event → Detection → CorrelationCandidate → Incident → **Decision** → future Response.
6A `IncidentDecision` means *promotion*, not permission to respond; do not reuse or rename it.
Create a separate decision namespace. Keep lifecycle status, disposition, severity, heuristic risk,
confidence, recommendation and execution outcome distinct. Risk is not a malware probability.

Incident statuses remain OPEN/INVESTIGATING/RESOLVED; disposition remains UNDETERMINED/BENIGN/
FALSE_POSITIVE/CONFIRMED_THREAT. Evaluation must not transition, reopen or otherwise mutate a case.
There is no approved production promotion policy for low-confidence context-only Candidates.
Do not add one to manufacture Incidents for this milestone. Tests use explicit test-only cases.

**Existing6A boundary:** there is no authenticated operator/status API. Current operator
CLI is read-only and uses local database access. Its free-form actor IDs or a typed `yes` cannot
be treated as authenticated approval. The user selected local approval by the account that installed
AegisX on the protected machine; remote approvers are excluded. This is the chosen direction,
not an implemented identity verifier. No approval/executor implementation until the exact local
authorization mechanism is reviewed. Local OS ownership is not remote RBAC or protection against
a compromised administrator. Ordinary evaluation does not confer approval authority.

## First implementation slice proposed

Input is one existing Incident UUID plus an explicitly selected policy identity/version.
Independent Detection inspection remains informational and cannot create an executable decision
or bypass Incident promotion. No evaluation from inside telemetry ingestion in this slice.

Add a typed `DecisionPolicy`, immutable registry and pure engine. Policies expose stable ID,
positive version, description, immutable validated configuration/digest and deterministic evaluation.
Reject duplicate keys and ambiguous matches; never choose whichever policy registered first.
Optional severity/risk/confidence thresholds are typed, ordered and range checked, including bool
rejection for numeric thresholds. No fabricated production attack thresholds or attack policies.

Register only an explicitly conservative `HUMAN_REVIEW_ONLY` policy: valid active Incidents need
human review; resolved or BENIGN/FALSE_POSITIVE cases justify no security action. A
CONFIRMED_THREAT disposition still does not authorize a concrete action. Unknown policy,
ambiguous/invalid configuration, incomplete/cross-device evidence or inconsistent input is BLOCKED.
No low-severity rule, number of matches, filename or UID0 alone authorizes anything.

Outcomes: `NO_SECURITY_ACTION`, `HUMAN_REVIEW`, `BLOCKED`. Initial action vocabulary is `NONE` or
`MANUAL_REVIEW`, never a registered destructive action. Persist reason codes and bounded readable
reasons, facts supporting them, benign alternatives and missing evidence. Readers must see
`execution_supported=false`; do not offer a fake approve/execute button or imply that no matches
mean the endpoint is safe. No AI or threat-family attribution.

## Persistence and transaction proposal

Add `DecisionEvaluation`, with a proper Alembic migration; never alter6A rows or Event payloads:

- UUID primary key, Incident/Device FKs, Incident version observed, created_at;
- immutable policy identity/version/configuration snapshot and digest; unresolved policy identity
  represented explicitly rather than pretending an unknown name resolved to a valid policy;
- evaluator/input format version, canonical input digest and unique evaluation key;
- outcome, recommended action, reason codes/reasons, execution_supported=false;
- immutable incident-assessment snapshot and exact Event/Detection/Candidate evidence references;
- evaluating local account context for diagnostics, not a claim of authenticated approval.

Use relational evidence association tables with FKs for exact links, not unchecked UUID strings
alone. Default RESTRICT deletion for referenced decisions/evidence; no broad retention-policy change
or silent deletion of an audit chain. Existing Incident-linked evidence already remains protected.
Only bounded assessment data and identifiers are copied; no tokens, full command lines or secret
raw telemetry in reasons/audit. Policy artifact snapshot is stored on each evaluation; no editable
production policy table/editor or remote policy distribution is needed initially.

Load the Incident and full relevant evidence membership consistently in a short PostgreSQL
REPEATABLE READ transaction. The canonical digest includes assessment fields, all evidence
identifiers/immutable facts used, registry/configuration digest and explicit policy selection.
**Do not rely on Incident.version alone** to identify an unchanged evidence membership. Exclude
generated_at/evaluation wall time from deterministic keys; no age-based rule in this initial policy.
At most1000 evidence references total may be processed; over-limit fails closed with an explicit
bounded error, not a partial actionable assessment. The limit is an engineering default for review.

Same input/policy/evaluator key returns the existing immutable evaluation. Changed evidence,
assessment, policy/configuration or evaluator version creates a new record and never overwrites
the old one. A unique constraint arbitrates concurrent identical evaluation. Retry the entire
transaction at most twice on serialization/unique-snapshot conflicts; otherwise return a bounded
error. No unbounded retry, no successful audit claim if COMMIT fails. Operational logs record only
sanitized identity/outcome/failure category. This does not constitute tamper-proof audit against DB admins.

Evaluation uses its own transaction after evidence was already committed. Failure must never
roll back Event/Detection/CorrelationCandidate/Incident evidence. Missing Incident creates nothing.
The reference-limit error may be logged without creating a truncated DecisionEvaluation; it is
not an executable outcome and is returned as failure to CLI.

## Modules and CLI boundary proposed

New `decision/{types,policy,registry,engine}.py`, `services/decision.py`, decision model/migration
and a dedicated decision CLI module. Existing read-only operator entrypoint stays read-only.
Launcher dispatch separates explicitly mutating decision-evaluation from inspection commands.

Proposed commands (not implemented):

```text
aegisx decision evaluate INCIDENT_UUID --policy HUMAN_REVIEW_ONLY --policy-version 1
aegisx decision show DECISION_UUID [--json]
```

Evaluate explicitly writes the audit record; show is read-only. Explanations distinguish observed
facts, behavior assessment, risk, confidence, benign alternatives, policy reasons and unavailable
capabilities. Escape control characters; keep versioned bounded JSON. No automatic stack startup,
sudo, helper grant, shell commands derived from telemetry or prompt during background collection.

No `approve`/`execute` command in the first slice. Later approval must bind an authenticated actor,
exact action/target, decision/input digest, policy version and expiration; any changed evidence,
target incarnation, policy, workflow/disposition or revoked capability requires re-evaluation.
PID alone cannot identify a target; future process actions require device/boot/PID/start identity
and a separately designed race-safe executor. Printing a command is not executing or approving it.

## Required tests and acceptance

Pure policy matching/nonmatching/benign/invalid cases; threshold boundaries and bool coercions;
unknown/duplicate/conflicting policies; UNDETERMINED and CONFIRMED_THREAT do not execute; no6A
mutations; evidence/device mismatch and over-limit failures; exact evidence links; same-input
idempotency, changed input/policy and concurrent evaluation; stale Incident version is not the
sole digest; DB failure leaves authoritative evidence intact; exact PostgreSQL readback, migration
round trip, CLI mutation separation/control-character sanitization, no approval/executor path.

Run full API/PostgreSQL, affected agent/launcher tests, Ruff/format/strict mypy, migrations,
foundation/Compose and scoped whitespace checks. No native attack or host permission change is
required for this non-executing foundation. It must not be labeled working protection/blocking.

## Decisions requiring review before code

Local-only approval direction is confirmed. Review the first-slice implementation plan before
source implementation; exact approval/privileged-executor mechanics stay a later gate.
Policy/digest persistence, RESTRICT audit relationships and
1000-reference cap are engineering proposals, not already-approved6A changes. Remote auth/RBAC,
actual approval service, privileged executor, notification/UI, response policies, automated block,
reopening/rescoring Incidents and additional detection packs remain outside the first slice.
