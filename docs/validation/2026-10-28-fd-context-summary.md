# FD context summary acceptance — 2026-10-28

Scope: read-only navigation of existing EXEC_FD_PATH Detections. This does not
lower the underlying match rate, identify the resolved executable, attribute an
attack or introduce a benign allowlist. No Event/Detection/rule/score changes,
migrations, helper updates, restarts, root Python, new privileges or response actions.

## What is now testable

`aegisx fd-summary` groups the latest24hours by device, persisted severity/score,
real-UID context and FD syntax family. It emits count, distinct valid process
incarnations within each group, unknown-identity count, time range, and sample
Detection/Event IDs. Incarnations include device+boot+PID+start time, not PID alone.
Samples are navigation, not representative benign/malicious classifications.
There is no summed risk number and no automatic promotion/block.

At most20000matching Detections are streamed in batches500, with one lookahead;
scan truncation and group truncation are separate explicit flags. Group output is
at most200. Half-open UTC windows are default24hours/max7days; users may split
windows for busier endpoints. Counts are only for examined rows. No claim is made
that the cap detects adversarial noise-flooding; older evidence remains available
through narrower windows and ordinary Event/Detection queries.

## Tests and observed defects

Real SQLite/PostgreSQL tests cover repeated matches, PID reuse, boot/device
separation, same-device evidence join, strict UID types/bounds, malformed FD paths,
source/identity failures, window endpoints, empty results, scan lookahead boundary,
group caps, stable output and no writes/secrets. CLI subprocess tests exercise
JSON/text/error/refused bounds, actual low10 rule matches and sample evidence links.
Launcher delegation test refuses runtime/lock acquisition and preserves exit codes.

SQLite JSON scalar extraction converts boolean true/false to integer1/0. A test
caught true being misclassified as nonzero UID. The implementation now decodes
source JSON intact in bounded batches, validates the original UID type, and emits
none of that raw data. PostgreSQL and SQLite both pass the same type regression.
Initial test scaffolding also exposed missing unique dummy digests/evidence IDs
and empty SQLAlchemy metadata; these were fixed before acceptance, not counted as
product defects. Meaningful missing-query/missing-command RED failures were then
observed. Task2 intentionally RED CLI test was collected in an earlier full run;
that run's1failure is superseded by the completed327-case run, not hidden.

Full branch checks: API/PostgreSQL327passed (native-report audit uses a separate
retained evidence database), agent288passed/one opt-in native skip, launcher167,
Rust29; Ruff format/check, strict mypy, foundation/Compose and Alembic check passed.
No new native collector implementation exists in this change, so no new VM malware
or privileged fixture execution was necessary. Whole-branch review follows before
publication; it found no Critical/Important findings. The reviewer independently
ran21focused tests (one PG case intentionally skipped), and checked engine disposal
for synthetic failure/cancellation. Full PostgreSQL results are executor-provided.

Deferred minor, reproduced: explicit `--until 0001-01-01T00:00:00Z` with default
since underflows datetime and exits with traceback before querying. Present-day
windows are unaffected. No minor-only fix loop was performed.

Implementation decisions: summary not suppression/provenance (triage only);
decode intact JSON in batches500 to preserve UID types (more internal read bytes);
shared final query/CLI verification after expected CLI RED entered a full run;
flood completeness is explicitly not promised (split windows to inspect older
matches); physical invalid-JSON/UUID DB corruption is not repaired by a read model;
review did not repeat production deployment or full PostgreSQL (executor verifies
them, not a claim of two independent complete acceptance runs).

## Read-only daily-host smoke

At the frozen UTC window2026-10-27T15:08:08.006277 through
2026-10-28T15:08:08.006277 (exclusive end),10284matches became3groups:

| UID context | FD family | Matches | Distinct incarnations within group |
|---|---|---:|---:|
| Nonzero real UID | proc_self_fd | 5204 | 5204 |
| Nonzero real UID | dev_fd | 4968 | 4968 |
| Real UID0 | proc_self_fd | 112 | 112 |

No scan/group truncation or unknown identities in this snapshot. All remained
low/10. This is not delivery duplication; the matches reference distinct observed
process incarnations. Counts alone do not establish legitimacy or compromise.
No token, raw JSON, command arguments, device name or full path is exposed by the
summary. The unmodified active daily-host service keeps its installed helper.

Post-merge public launcher smoke also passed: `aegisx fd-summary` with a10row cap
reported scan_truncated=true, and `show detection`/`show event` opened the exact
linked sample. A later full cap window examined10355matches into3groups without
truncation. API327/agent288(+one native opt-in skip)/launcher167 were rerun on main;
lint/type/format/Compose/foundation and Alembic0008 checks passed. Existing unrelated
main edits, active daily-host service and root helper hash/capabilities are preserved.

## Remaining work

The actual underlying false-positive rate is NOT fixed by grouping. Reliable file
provenance (resolved file object/inode/origin and suitable process context) needs
an explicitly reviewed collector design; a later /proc lookup must not be passed
off as the historical executable of a completed exec. Current path syntax is not
enough for an exclusion or a block. No new collector/architecture was guessed here.
