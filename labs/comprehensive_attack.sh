#!/bin/bash
echo "🔥 KÍCH HOẠT CHIẾN DỊCH TẤN CÔNG TOÀN DIỆN (APT EMULATION) 🔥"

# 1. Stress Test eBPF (T1036) - Spawn 50 malicious processes rapidly
echo "[*] Spawning 50 malicious processes from /tmp..."
cp /usr/bin/python3 /tmp/svchost
for i in {1..50}; do
    /tmp/svchost -c "import time; time.sleep(60)" &
done

# 2. Obfuscation (T1027) - Multiple Base64 executions
echo "[*] Executing highly obfuscated commands..."
for i in {1..5}; do
    bash -c "echo 'cHJpbnQoIkhhY2tlZCIp' | base64 -d | python3 -c 'import time; time.sleep(60)'" &
done

# 3. Log Clearing (T1070) - Simulate aggressive log removal
echo "[*] Wiping system logs..."
touch /tmp/fake_syslog /tmp/fake_auth.log
for i in {1..3}; do
    rm -f /tmp/fake_syslog /tmp/fake_auth.log /var/log/syslog 2>/dev/null &
done

# 4. Privilege Escalation (T1548) - Sudo abuse
echo "[*] Attempting Privilege Escalation..."
sh -c 'su root -c "whoami" 2>/dev/null' &
sh -c 'sudo -n cat /etc/shadow 2>/dev/null' &

# 5. Network Scanning (T1046) - Rapid port scan
echo "[*] Initiating Network Scan..."
for port in 22 80 443 3389 5900; do
    nc -zvw1 127.0.0.1 $port 2>/dev/null &
done

# 6. C2 & Backdoors (T1571) - Open suspicious ports
echo "[*] Opening Backdoors (Ports 4444, 1337)..."
python3 -c "import socket, time; s=socket.socket(); s.bind(('127.0.0.1', 4444)); s.listen(1); time.sleep(60)" &
python3 -c "import socket, time; s=socket.socket(); s.bind(('127.0.0.1', 1337)); s.listen(1); time.sleep(60)" &

# 7. Cryptominer Simulation (Port 3333 Stratum)
echo "[*] Simulating Cryptominer connection..."
nc -vw1 8.8.8.8 3333 2>/dev/null &

# 8. Persistence (T1053) - Cron jobs
echo "[*] Installing Persistence via Cron..."
echo "* * * * * /tmp/svchost" > /tmp/evil_cron
bash -c "crontab /tmp/evil_cron 2>/dev/null" &

echo "⏳ Đang đợi các tiến trình hoàn tất... (60 giây để Agent có thời gian quét)"
sleep 60
rm -f /tmp/svchost /tmp/evil_cron /tmp/fake_syslog /tmp/fake_auth.log
echo "✅ Cuộc tấn công kết thúc!"
