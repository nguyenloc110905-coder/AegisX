# Zero-link exec: isolated VM trial

Candidate: `feature/exec-unlinked-detection`, based on main7e1d6b8.
Original checkpoint: native acceptance pending. Update2026-11-04: named linked,
unlinked and benign memfd cases passed in the [combined-candidate VM trial](
2026-11-04-low-memory-vm-results.md), with exact PG/rule readback. Runtime pressure
and release gates remain open. Synthetic fixtures alone never prove capture.

## Prepare now

Disposable x86_64 Linux with systemd and readable `/sys/kernel/btf/vmlinux`;
proposed profiles: Ubuntu24.04 LTS or Fedora. For the user's8GB host, the measured
split lab uses768MiB/1vCPU/20GiB thin disk with a1GiB host ceiling; do not allocate
4GiB or run the full build/database stack in that guest. Take a clean snapshot;
no personal data, shared folders or clipboard integration. Keep test traffic in
an isolated lab network; temporary NAT for dependencies is a separate step.
A virtual Ethernet NIC is not Wi-Fi/RF evidence. Supply OS/kernel and a normal
user terminal/SSH route when ready, never a chat password/private key.

## Install the exact candidate

Transfer/checkout the reviewed branch; match API, agent and built helper. Use the
developer installation instructions in `docs/aegisx-cli-manual.md`. Git,
uv/Python3.12, a working Compose provider/PostgreSQL and helper toolchain are still
needed; this is not a dependency-free package. Preserve existing .env/data/receipts.
No new migration is introduced. Python stays ordinary-user, never root.

```bash
git rev-parse HEAD
./scripts/install-aegisx
aegisx doctor
aegisx realtime-check
aegisx provenance-check
```

Missing helper: prepare its documented toolchain, run `make helper-build`, repeat
checks. Do not grant extra capabilities or bypass failed checks. On a fresh VM,
stop the service then explicitly consent to realtime and provenance:

```bash
aegisx stop
aegisx realtime-enable
aegisx provenance-enable
aegisx run
aegisx realtime-status
aegisx provenance-status
aegisx status
```

Check actual runtime coverage, not only receipt state. Unknown/unavailable capture,
stale runtime, journal refusal or ring loss makes this trial inconclusive.

## Harmless linked/unlinked control

In that VM only, this copies `/usr/bin/true`, executes the owned copy while linked,
then through the held FD after unlinking only that copy. No network, malware,
privilege elevation, persistence or system-file changes.

```bash
python3 - <<'PY'
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory(prefix="aegisx-zero-link-lab-") as directory:
    owned = Path(directory) / "owned-true"
    shutil.copyfile("/usr/bin/true", owned)
    owned.chmod(0o700)
    fd = os.open(owned, os.O_RDONLY)
    try:
        for label in ("linked-control", "zero-link"):
            if label == "zero-link":
                owned.unlink()
            print(f"{label}: preexec_links={os.fstat(fd).st_nlink}", flush=True)
            subprocess.run([f"/proc/self/fd/{fd}"], pass_fds=(fd,), check=True)
    finally:
        os.close(fd)
PY
```

fstat is a link-count control, not a universal inode/device oracle. A noexec temp
filesystem means the fixture did not run; report it or choose a lab-owned
executable filesystem, not a security-policy bypass. Cleanup is automatic: close
the FD and remove only the owned temp directory. Restore the VM snapshot if needed.

```bash
aegisx events --event-type process.exec_observed --limit 30 --json
aegisx detections --limit 30 --json
# Use actual IDs from those results:
aegisx show event EVENT_UUID --json
aegisx show detection DETECTION_UUID --json
aegisx local-verify
```

Find fixture Events by time/PID/path; unrelated Python activity may appear.

| Evidence | Expected new-rule result |
|---|---|
| v2 available regular final file, link_count1 | no EXEC_ZERO_LINK_FILE |
| v2 available regular final file, link_count0 | one EXEC_ZERO_LINK_FILE, low/10, exact Event link |
| v1, missing/unknown/unavailable metadata | no match; NOT proof the native trial passed |

Existing EXEC_FD_PATH may independently match both controls. Do not mistake it for
the new rule or turn overlapping scores into a malware probability. No new
Candidate, Incident or blocking is expected. Zero links do not prove memfd,
deletion intent, malicious content, original script identity or exploitation.

## Record the actual run

Keep commit, OS/kernel, commands, raw metadata, Event/Detection IDs, misses, benign
matches and capture gaps. Linked/unlinked native capture, persisted readback,
restart and offline replay on the user's new VM remain unexecuted until access
is supplied. Automated results below do not replace that acceptance.

## Automated verification and review, 2026-11-03

- Before implementation:6new positive/default-registry/HTTP failures; after
  implementation focused51passed/8dedicated-PostgreSQL skips.
- Independent review: Critical0, Important1, Minor0. Actual HTTP normalization
  erased bool/string/float evidence types before rule validation. Seven HTTP
  regressions reproduced202 instead of422 before the fix; v2-only raw guards now
  reject before normalization, preserving v1/no-provenance behavior. A strict
  parent JSON validator interaction initially rejected valid timestamp strings;
  the final rule uses normal UUID/time parsers and strict v2 raw/nested fields.
- Final focused rule+HTTP/SQLite/PostgreSQL73passed. Complete API/PostgreSQL
  `AEGISX_TEST_POSTGRES_URL=... uv run --project apps/api pytest apps/api/tests -q`:
  **545passed,1private credential-native-report skip** on a dedicated temporary DB.
- `make agent-test launcher-test`:407passed/5native opt-ins and255passed/1native
  installer opt-in. Native skips are not counted as successful guest tests.
- API/agent/launcher Ruff format/check and strict mypy64/31/14sourcefiles passed.
  Foundation, Podman Compose config, Alembic0008current/heads and branch whitespace
  passed. No migration or native helper source change; no new Rust/native proof.
- Main, installed host helper/service/consent and development database untouched.
  The isolated test container is stopped after verification; no main merge/push
  is implied. This is a candidate for real VM testing, not native acceptance.

Engineering decisions: use existing metadata rather than another collector;
require v2 and preserve historical v1/no-provenance compatibility; reject v2 raw
coercion before ingestion rather than trying to recover original types later.
Costs: optional capture means reduced coverage when disabled/unsupported; low/10
can include legitimate activity; malformed v2 batches now reject422; no measured
performance or broad distro guarantee. No Minor review findings were deferred.
