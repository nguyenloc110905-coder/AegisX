#!/bin/bash
# Only the opt-in native test executable gets exact guest capabilities.
set -euo pipefail
test "$(id -u)" -eq 0
test "$(systemd-detect-virt --vm)" = kvm
grep -q '^disposable=true$' /etc/aegisx-disposable-lab
mapfile -t candidates < <(python3 - <<'PY'
import json
from pathlib import Path
base = Path('/home/aegisxlab')
for line in (base / 'native-build-logs/rust-test-artifacts.jsonl').read_text().splitlines():
    artifact = json.loads(line)
    if (artifact.get('reason') == 'compiler-artifact'
            and artifact['target']['name'] == 'provenance_native'
            and artifact['profile'].get('test') and artifact.get('executable')):
        executable = Path(artifact['executable'])
        assert executable.resolve(strict=True).is_relative_to(base / 'source/components/ebpf-helper/target')
        assert executable.is_file() and not executable.is_symlink()
        print(executable)
PY
)
test "${#candidates[@]}" -eq 1
test ! -L "${candidates[0]}"
install -o root -g root -m 755 "${candidates[0]}" /opt/aegisx-provenance-lab/provenance-native-test
restorecon /opt/aegisx-provenance-lab/provenance-native-test
setcap cap_bpf,cap_perfmon=ep /opt/aegisx-provenance-lab/provenance-native-test
getcap /opt/aegisx-provenance-lab/provenance-native-test
sha256sum "${candidates[0]}" /opt/aegisx-provenance-lab/provenance-native-test
