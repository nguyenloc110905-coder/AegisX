# Zero-link exec: isolated VM trial

Candidate: `feature/exec-unlinked-detection`, based on main7e1d6b8.
**New native acceptance: pending.** Synthetic database fixtures do not prove capture.

## Prepare now

Disposable x86_64 Linux with systemd and readable `/sys/kernel/btf/vmlinux`;
proposed profiles: Ubuntu24.04 LTS or Fedora. About4GiB RAM/2vCPU/25GiB disk is a
lab starting point, not a measured product requirement. Take a clean snapshot;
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
is supplied. Automated results are recorded separately after verification.
