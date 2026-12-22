# CI Classroom Demo

This branch is a dedicated, deterministic lint demonstration, separate from the full project CI.
It checks only ci-classroom/sample.py with pinned Ruff 0.16.5, rule F401.
It does not exercise the project's database, async tests, native runtime or course coverage.

To show RED: add "import os" as the first line of sample.py and commit on this branch.
To show GREEN: remove that unused import and commit on this branch.
Use the GitHub file editor (pencil) and commit to this same branch. Do not merge it into main.

For a repeatable presentation, open the recorded red or green workflow run and choose
Re-run jobs -> Re-run all jobs. A rerun checks that run's original commit, not the newest branch head.

Expected red: Classroom lint sample fails in "Check classroom sample for unused imports" with F401.
Expected green: that same step reports "All checks passed!" and the job succeeds.
Runner/network/install outages remain possible; inspect the failing step before interpreting a red run.
