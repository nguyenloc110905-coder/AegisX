# Readable detection feedback — bounded verification

## Delivered and not delivered

Branch `feature/detection-readable-cli`, based on main `0faecae`.
Implementation `b98346c`; research documentation `b46e5fc` does not change app source.
Default text for status/watch/detections/show-detection now explains existing
projections in Vietnamese and supplies read-only evidence inspection commands.
Machine-readable `--json`, scores, policies, queries, schemas and exit codes remain
unchanged. Other CLI command renderers remain unchanged in this slice.

No new malware detector, file collector, ransomware coverage, score policy,
permission, migration, response executor or native capture is delivered here.
The separate catalog has ten initial research records, not ten detected families;
its source-depth and inaccessible/partial sources are recorded explicitly.

## Verification

Reuse the existing lab API venv without installing dependencies. Always use the
absolute branch source path, because real CLI subprocess tests change cwd and a
relative PYTHONPATH could import the reused venv's other checkout.

From branch `apps/api`, controller's fresh complete run:

```bash
env -u DATABASE_URL -u AEGISX_DATABASE_URL -u AEGISX_TEST_POSTGRES_URL PYTHONPATH=/home/nguyenloc/Documents/DuanCode/AegisX/.worktrees/detection-readable-cli/apps/api/src /home/nguyenloc/Documents/DuanCode/AegisX/.worktrees/detection-v1-vm/apps/api/.venv/bin/python -m pytest -q
```

Result: **507 passed, 77 skipped in30.64s**. Implementer separately recorded the
same507/77 on final source in26.87s. Skips comprise76 dedicated PostgreSQL cases
and1 case requiring a private native acceptance report plus PostgreSQL. None are
claimed as integration/native passes. Ruff check and format121files pass; strict
mypy65sourcefiles passes. Whole-range Git whitespace check passes.

TDD evidence: initial22assertion failures before implementation, then38focused
passes/2PGskips. A later plain-language/next-step clarification had7RED assertion
failures, then final focused54passed/2PGskips. No unresolved test failures or warnings
were reported. Tests include actual SQLite CLI subprocesses, JSON contract/order,
missing exit4, status/watch, escaping, pagination, unknown rules and empty results.

Controller also invoked the branch's actual CLI against the existing daily
database, read-only, for status and the newest EXEC_TEMP_PATH Detection. It returned
the user's previous lab record `44e5298f-b490-43e2-a7d3-69e205efaa1b`, source Event
`d8eff1a6-a28f-5e60-82f3-10281ad657e1`, with readable text and correct inspection
commands. This is stored-evidence presentation proof, not new native capture.

## Independent reviews and remaining issue

Task reviewer: spec PASS, quality PASS, no findings for e918233..b98346c.
Whole-branch reviewer: no Critical/Important issues for0faecae..b46e5fc;
ready to merge for this bounded scope with one Minor:

- At offset100000, a nonempty result with has_more=true can recommend an offset
  above the CLI's100000limit. Query bounds remain enforced, so it fails safely,
  but that next-page instruction is unusable. Narrow the time/device/rule filter
  rather than following that instruction. Fix is deferred; it is not claimed fixed.

Reviewers inspected source consistency but did not rerun the reported suites.
The final reviewer did not independently validate every external research source,
native coverage, PostgreSQL behavior, unrelated code, or the future ransomware pack.

## Decisions and rollout boundary

- Keep this presentation change separate from scoring redesign: avoid changing the
  meaning of existing evidence without a versioned, tested assessment design.
  Cost: users do not receive stronger detection or meaningful aggregate scoring yet.
- Pin source path absolutely for reused-venv tests: otherwise subprocesses could
  validate the wrong source. Cost: the recorded commands are checkout-specific.
- Defer the extreme-offset instruction defect: no evidence/query correctness or
  safety failure, and primary priority remains behavioral detection. Cost: affected
  users must narrow filters until that minor instruction is repaired.

No merge, push, installation, service restart, helper permission change, VM boot,
database mutation, or modification of the main checkout's user-owned files occurred.
The installed `aegisx` command still uses the old main source until a separate
integration/rollout decision. This report does not complete the broader roadmap.
