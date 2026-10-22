# Current Persistence development branches

Snapshot: 2026-10-22. This table covers the active Persistence stack only; other
existing branches/worktrees have not been changed or deleted.

| Branch | Verified base | Scope since that base |
| --- | --- | --- |
| `feature/persistence-evidence` | `main` at `c1aed3d` | Existing Persistence scanner/native isolation and installer work; checkpoint `bbdb88e`, still incomplete. |
| `feature/persistence-sandbox-verifier` | `feature/persistence-evidence` at `bbdb88e` | Only pure process-profile validation, tests/docs; checkpoint `3662286`. |
| `feature/persistence-process-observer` | `feature/persistence-sandbox-verifier` at `3662286` | Only pinned unprivileged kernel metadata acquisition, tests/docs and this branch map. |
| `feature/persistence-observation-worker` | `feature/persistence-process-observer` at `d36dab0` | Only owned subprocess/deadline/IPC cleanup around the reader, including its shared budget guard. |
| `docs/persistence-verifier-design` | `feature/persistence-observation-worker` at `cae5d6b` | Only the proposed privileged-acquisition amendment and review/progress documentation; no implementation. |
| `feature/persistence-native-verifier` | `docs/persistence-verifier-design` at `86000b2` | Native bounded acquisition session only, tests and docs. No Python coordinator/receipt-v2 wiring, privileged install or full installed acceptance. |
| `feature/persistence-verifier-coordinator` | `feature/persistence-native-verifier` at `2d516ff` | Ordinary-user native-report decoding and pipe/socket coordination; uncertain-completion recovery tests. Partial Task 2, no full acceptance digest, receipt-v2, host install or new rules. |
| `feature/persistence-verifier-hardening` | `feature/persistence-verifier-coordinator` at `599c310` | Resolve the three deferred coordinator findings and audit acceptance/host-policy gates. No relaxed compatibility rule or installed-host acceptance. |
| `docs/persistence-systemd-compatibility` | `feature/persistence-verifier-hardening` at `53c985b` | Written controlled-profile and crash-dump-boundary amendment for review only. No policy implementation or host change. |

These are stacked branches: a child inherits its base's commits. Review its own
change using the recorded base, not the whole inherited history. For example,
from the observer checkout:

```bash
git diff --stat 3662286..HEAD
git log --oneline 3662286..HEAD
```

For only the observation-worker changes, use `d36dab0..HEAD` from its checkout.

Every checkpoint has its own commit, tests and documented limitations. New CLI,
rules, journal admission and privileged installation do not belong in the observer
branch. Checkpoints are published on their dedicated remote branches to preserve
progress; publication is not a main merge or installed acceptance. No branch was
merged, force-reset or deleted by the observation-worker checkpoint.
Main and its unrelated working changes are preserved. These components are not
yet present in the stable installed `aegisx` command.
