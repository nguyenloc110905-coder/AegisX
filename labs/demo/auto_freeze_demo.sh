#!/usr/bin/env bash
# Tangible, reproducible demo of AUTO-BLOCK (process freeze).
#
# Starts `aegisx live --respond --arm` (auto-freeze on a critical detection), then
# launches a BENIGN reverse-shell-shaped process as a NEW process. AegisX detects it
# and freezes it (SIGSTOP) automatically — no human — then we thaw it (SIGCONT) to
# prove the action is fully reversible.
#
# Benign: the "reverse shell" connects to a closed loopback port (refused instantly)
# — no shell to any attacker, no network egress. Nothing malicious runs. No root
# needed (it freezes our own process). Self-cleaning on exit.
set -u
LOG="$(mktemp)"
FPID=""
WPID=""
cleanup() {
  [ -n "$FPID" ] && { kill -CONT "$FPID" 2>/dev/null; kill -9 "$FPID" 2>/dev/null; }
  [ -n "$WPID" ] && kill -9 "$WPID" 2>/dev/null
  pkill -9 -f "aegisx live --respond" 2>/dev/null
  rm -f "$LOG"
}
trap cleanup EXIT

echo "1) starting AegisX armed auto-freeze watcher (score>=90, reversible)…"
aegisx live --respond --arm --respond-threshold 90 --interval 0.5 >"$LOG" 2>&1 &
WPID=$!
for _ in $(seq 1 25); do grep -q "watching for new" "$LOG" 2>/dev/null && break; sleep 1; done
echo "   watcher armed and watching."

echo "2) launching a BENIGN reverse-shell-shaped process (closed loopback port)…"
bash -c 'bash -i >& /dev/tcp/127.0.0.1/9 0>&1 & sleep 30 & wait' >/dev/null 2>&1 &
FPID=$!
echo "   pid=$FPID  argv=[$(tr '\0' ' ' </proc/$FPID/cmdline 2>/dev/null)]"

echo "3) waiting for AegisX to auto-freeze it…"
FROZEN=no
for i in $(seq 1 12); do
  s=$(awk '{print $3}' "/proc/$FPID/stat" 2>/dev/null)
  if [ "$s" = "T" ]; then FROZEN=yes; echo "   >>> AUTO-FROZEN after ~${i}s (state=T, stopped) <<<"; break; fi
  sleep 1
done
sed -E 's/\x1b\[[0-9;]*m//g' "$LOG" | grep "ĐÃ ĐÓNG BĂNG" | head -1 | sed 's/^ */   watcher: /'

echo "4) thawing it back (SIGCONT) to prove reversibility…"
kill -CONT "$FPID" 2>/dev/null; sleep 1
echo "   state after thaw: $(awk '{print $3}' "/proc/$FPID/stat" 2>/dev/null) (S/R = running again)"

echo
[ "$FROZEN" = yes ] && echo "RESULT: PASS — AegisX auto-froze the threat, reversibly." \
                     || echo "RESULT: not frozen (see $LOG)"
