#!/usr/bin/env bash
# AegisX exec guard — refuse reverse shells / fileless / /dev/shm programs BEFORE they run.
#
#   sudo bash scripts/install-exec-guard.sh              install + start (enforce)
#   sudo bash scripts/install-exec-guard.sh --audit      install, log only, never refuse
#   sudo bash scripts/install-exec-guard.sh --uninstall  stop and remove
#
# Two services: the guard refuses three unmistakable shapes by itself; the gate keeps other
# suspicious commands from starting until AegisX Protect (or you, in its popup) answers.
# Turn only the gate off:  sudo systemctl disable --now aegisx-exec-gate
#
# Build first, as your normal user (no root needed):
#   cargo build --release --offline --manifest-path components/exec-guard/Cargo.toml
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$HERE/components/exec-guard/target/release/aegisx-exec-guard"
DEST=/usr/libexec/aegisx/aegisx-exec-guard
UNIT=/etc/systemd/system/aegisx-exec-guard.service
GATE_SRC="$HERE/components/exec-guard/target/release/aegisx-exec-gate"
GATE_DEST=/usr/libexec/aegisx/aegisx-exec-gate
GATE_UNIT=/etc/systemd/system/aegisx-exec-gate.service
MODE=enforce

[ "$(id -u)" = 0 ] || { echo "Cần chạy bằng sudo: sudo bash $0 $*"; exit 1; }
case "${1:-}" in
  --uninstall)
    systemctl disable --now aegisx-exec-guard.service aegisx-exec-gate.service 2>/dev/null || true
    rm -f "$DEST" "$UNIT" "$GATE_DEST" "$GATE_UNIT"; systemctl daemon-reload
    echo "[ok] Đã gỡ AegisX exec guard."; exit 0 ;;
  --audit) MODE=audit ;;
  "") ;;
  *) echo "tham số không hợp lệ: $1"; exit 2 ;;
esac
[ -x "$SRC" ] && [ -x "$GATE_SRC" ] || { echo "Chưa build. Chạy (không cần sudo):"
                   echo "  cargo build --release --offline --manifest-path $HERE/components/exec-guard/Cargo.toml"; exit 1; }
grep -qw bpf /sys/kernel/security/lsm || { echo "Kernel không bật BPF LSM (lsm=…,bpf) — không thể chặn trong kernel."; exit 1; }

OWNER="${SUDO_USER:-root}"
GID="$(id -g "$OWNER")"
install -D -o root -g root -m 0755 "$SRC" "$DEST"
command -v restorecon >/dev/null && restorecon -F "$DEST" || true

cat > "$UNIT" <<UNIT
[Unit]
Description=AegisX exec guard (BPF LSM: refuse reverse shells, fileless and /dev/shm programs)
After=local-fs.target

[Service]
Type=simple
ExecStart=$DEST --mode $MODE --event-gid $GID
Restart=on-failure
RestartSec=5
RuntimeDirectory=aegisx-guard
RuntimeDirectoryMode=0755
# Only what loading a BPF LSM program and the start-up self-test need.
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_MAC_ADMIN CAP_SYS_RESOURCE CAP_SETUID CAP_SETGID CAP_CHOWN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/dev/shm
ProtectKernelModules=yes
ProtectClock=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
LimitMEMLOCK=infinity

[Install]
WantedBy=multi-user.target
UNIT
install -D -o root -g root -m 0755 "$GATE_SRC" "$GATE_DEST"
command -v restorecon >/dev/null && restorecon -F "$GATE_DEST" || true
# No mount namespace options here: the gate must see the same paths as the programs it judges.
# Every program start waits for this service, so systemd ends it if it stops responding; the
# kernel then lets everything run as if it were not installed.
cat > "$GATE_UNIT" <<UNIT
[Unit]
Description=AegisX exec gate (suspicious commands wait for an answer before they start)
After=local-fs.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=notify
NotifyAccess=main
ExecStart=$GATE_DEST --gid $GID
WatchdogSec=6
WatchdogSignal=SIGKILL
TimeoutStopSec=3
Restart=on-failure
RestartSec=5
RuntimeDirectory=aegisx-gate
RuntimeDirectoryMode=0755
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_SYS_NICE CAP_IPC_LOCK
NoNewPrivileges=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX
LimitNOFILE=4096
LimitMEMLOCK=infinity
OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable aegisx-exec-guard.service aegisx-exec-gate.service
systemctl restart aegisx-exec-gate.service || echo "[cảnh báo] exec gate không khởi động được — xem: journalctl -u aegisx-exec-gate -n 30"
systemctl restart aegisx-exec-guard.service  # an update must replace the running guard
sleep 3
if [ -f /run/aegisx-guard/status.json ]; then
  echo "[ok] AegisX exec guard đang chạy:"; cat /run/aegisx-guard/status.json
  systemctl is-active --quiet aegisx-exec-gate.service && echo "[ok] AegisX exec gate đang chạy (giữ lệnh đáng ngờ trước khi chạy)."
else
  echo "[lỗi] guard không khởi động được — xem: journalctl -u aegisx-exec-guard -n 30"
  journalctl -u aegisx-exec-guard -n 15 --no-pager || true
  exit 1
fi
