#!/bin/bash
# Revoke only lab helper capabilities after exporting evidence; retain the VM disk.
set -euo pipefail
test "$(id -u)" -eq 0
test "$(systemd-detect-virt --vm)" = kvm
grep -qx 'disposable=true' /etc/aegisx-disposable-lab
test "$(cat /proc/sys/kernel/pid_max)" = 4194304
for helper in \
    /usr/libexec/aegisx/aegisx-ebpf-helper \
    /opt/aegisx-provenance-lab/aegisx-ebpf-helper \
    /opt/aegisx-provenance-lab/read-fault-helper \
    /opt/aegisx-provenance-lab/load-fault-helper \
    /opt/aegisx-provenance-lab/provenance-native-test; do
    test -f "$helper" && test ! -L "$helper"
    test "$(stat -c %u "$helper")" = 0
    test "$(stat -c %a "$helper")" = 755
    if test -n "$(getcap "$helper")"; then
        setcap -r "$helper"
    fi
    test -z "$(getcap "$helper")"
done
printf '{"helper_capabilities_removed":5,"pid_max":4194304,"guest_only":true}\n'
