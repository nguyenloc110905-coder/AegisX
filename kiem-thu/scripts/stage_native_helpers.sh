#!/bin/bash
# Administrator stages root-owned artifacts only inside the authorized guest.
set -euo pipefail
test "$(id -u)" -eq 0
test "$(systemd-detect-virt --vm)" = kvm
grep -q '^disposable=true$' /etc/aegisx-disposable-lab
base=/home/aegisxlab
release="$base/source/components/ebpf-helper/target/release/aegisx-ebpf-helper"
test -x "$release"
test -f "$base/native-build-logs/status"
install -d -o root -g root -m 755 /usr/libexec/aegisx /opt/aegisx-provenance-lab
install -o root -g root -m 755 "$release" /usr/libexec/aegisx/aegisx-ebpf-helper
install -o root -g root -m 755 "$release" /opt/aegisx-provenance-lab/aegisx-ebpf-helper
install -o root -g root -m 755 "$base/credential-fixture" /opt/aegisx-provenance-lab/credential-fixture
for fault in read-fault load-fault; do
    install -o root -g root -m 755 "$base/native-target-$fault/release/aegisx-ebpf-helper" "/opt/aegisx-provenance-lab/$fault-helper"
done
for helper in /usr/libexec/aegisx/aegisx-ebpf-helper /opt/aegisx-provenance-lab/*helper; do
    restorecon "$helper"
    setcap cap_bpf,cap_perfmon=ep "$helper"
    getcap "$helper"
done
sha256sum /usr/libexec/aegisx/aegisx-ebpf-helper /opt/aegisx-provenance-lab/*helper
