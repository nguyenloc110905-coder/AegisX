# Current Persistence development branches

Snapshot: 2026-10-20. This table covers the active Persistence stack only; other
existing branches/worktrees have not been changed or deleted.

| Branch | Verified base | Scope since that base |
| --- | --- | --- |
| `feature/persistence-evidence` | `main` at `c1aed3d` | Existing Persistence scanner/native isolation and installer work; checkpoint `bbdb88e`, still incomplete. |
| `feature/persistence-sandbox-verifier` | `feature/persistence-evidence` at `bbdb88e` | Only pure process-profile validation, tests/docs; checkpoint `3662286`. |
| `feature/persistence-process-observer` | `feature/persistence-sandbox-verifier` at `3662286` | Only pinned unprivileged kernel metadata acquisition, tests/docs and this branch map. |

These are stacked branches: a child inherits its base's commits. Review its own
change using the recorded base, not the whole inherited history. For example,
from the observer checkout:

```bash
git diff --stat 3662286..HEAD
git log --oneline 3662286..HEAD
```

Every checkpoint has its own commit, tests and documented limitations. New CLI,
rules, journal admission and privileged installation do not belong in the observer
branch. No branch was merged, pushed, force-reset or deleted by this checkpoint.
Main and its unrelated working changes are preserved. These components are not
yet present in the stable installed `aegisx` command.
