#!/bin/bash
# Atomic Red Team - Lightweight Linux Emulator
# Maps directly to MITRE ATT&CK techniques

echo "☢️  Starting Atomic Red Team emulation for AegisX..."

# T1036.005 - Masquerading: Match Legitimate Name or Location
echo "[*] T1036.005: Executing payload from suspicious /tmp directory..."
cp /usr/bin/python3 /tmp/kworker
# Sleep is added so the /proc poller has time to catch it!
/tmp/kworker -c "import time; time.sleep(5)" &
PID_T1036=$!

# T1027 - Obfuscated Files or Information
echo "[*] T1027: Executing obfuscated bash command (base64)..."
bash -c "echo 'cHJpbnQoIkhhY2tlZCIp' | base64 -d | python3 -c 'import time; time.sleep(5)'" &
PID_T1027=$!

# T1053.003 - Scheduled Task/Job: Cron
echo "[*] T1053.003: Simulating malicious Cron job creation..."
# We don't want to actually break the user's crontab, so we write to a fake one in tmp
# The rule CronPersistenceRule triggers on 'crontab' command execution
crontab -l > /tmp/mycron 2>/dev/null || true
echo "* * * * * /tmp/kworker -c 'import time; time.sleep(5)'" >> /tmp/mycron
# Fake the crontab apply (we won't actually apply it to be safe, just run the command)
bash -c "crontab -l 2>/dev/null; sleep 5" &
PID_T1053=$!

# T1070.004 - Indicator Removal on Host: File Deletion
echo "[*] T1070.004: Clearing system logs..."
# The rule LogClearingRule triggers on 'rm' targeting log files
bash -c "rm -f /tmp/dummy.log /var/log/auth.log 2>/dev/null; sleep 5" &
PID_T1070=$!

# T1571 - Non-Standard Port (Backdoor)
echo "[*] T1571: Opening a listener on a known backdoor port (4444)..."
python3 -c "import socket, time; s=socket.socket(); s.bind(('127.0.0.1', 4444)); s.listen(1); time.sleep(5)" &
PID_T1571=$!

echo "⏳ Waiting for AegisX Agent to poll..."
sleep 6

echo "🧹 Cleaning up..."
kill -9 $PID_T1036 $PID_T1027 $PID_T1053 $PID_T1070 $PID_T1571 2>/dev/null || true
rm -f /tmp/kworker /tmp/mycron
echo "✅ Emulation complete."
