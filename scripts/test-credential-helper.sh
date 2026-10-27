#!/bin/sh
# Native proof only; the caller starts credential_fixture.c as guest root first.
set -eu
if [ "$#" -ne 3 ] || [ "$1" != /usr/libexec/aegisx/aegisx-ebpf-helper ]; then
    echo "usage: $0 /usr/libexec/aegisx/aegisx-ebpf-helper ROOT_FIXTURE_PID normal|overflow (disposable VM only)" >&2
    exit 2
fi
if [ "$(id -u)" -eq 0 ] || [ ! -r /etc/aegisx-disposable-lab ]; then
    echo "requires ordinary-user parent inside explicitly marked disposable VM" >&2
    exit 3
fi
python3 - "$1" "$2" "$3" <<'PY'
import json
import os
from pathlib import Path
import platform
import socket
import stat
import struct
import subprocess
import sys
import time

helper_path = Path(sys.argv[1])
expected_tgid = int(sys.argv[2])
assert 0 < expected_tgid <= 2147483647
scenario = sys.argv[3]
assert scenario in {"normal", "overflow"}
metadata = helper_path.lstat()
assert stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
assert not metadata.st_mode & 0o022
caps = subprocess.check_output(["getcap", "-n", str(helper_path)], text=True).strip().split()
assert caps == [str(helper_path), "cap_perfmon,cap_bpf=ep"], caps
trigger = Path.home() / "credential-lab" / "trigger"
assert not trigger.exists(), "stale fixture trigger: use a fresh test directory"
header = struct.Struct("!4sHHI")

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def send(kind, payload):
    body = canonical(payload)
    agent.sendall(header.pack(b"AGXR", 2, kind, len(body)) + body)

def receive():
    raw = agent.recv(16 * 1024 + header.size + 1)
    assert len(raw) >= header.size, "short helper frame"
    magic, version, kind, length = header.unpack_from(raw)
    body = raw[header.size:]
    assert magic == b"AGXR" and version == 2 and length == len(body) <= 16 * 1024
    payload = json.loads(body)
    assert canonical(payload) == body
    assert kind != 6, f"helper fatal: {payload.get('category')}"
    return kind, payload

def status(pid):
    return dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)

agent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
agent.settimeout(8)
helper = subprocess.Popen([str(helper_path)], env={
    "AEGISX_HELPER_FD": str(child.fileno()), "AEGISX_EBPF_CREDENTIALS": "1",
    "AEGISX_EBPF_HEARTBEAT_SECONDS": "1",
}, pass_fds=(child.fileno(),), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
   stderr=subprocess.PIPE)
child.close()
events, health = [], []
fixture_children = set()
previous_sequence = 0
try:
    kind, hello = receive()
    assert kind == 1 and hello["credentials"] == {"requested":True,"state":"active","reason":None}, hello
    session = hello["session_id"]
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        kind, payload = receive()
        sequence = payload["sequence"]
        assert sequence == previous_sequence + 1
        previous_sequence = sequence
        assert payload["session_id"] == session
        send(100, {"session_id":session, "sequence":sequence})
        if kind == 8:
            assert payload["before"] != payload["after"]
            assert payload["task_start_time_ns"] <= payload["kernel_entry_time_ns"] <= payload["kernel_event_time_ns"]
            events.append(payload)
        elif kind == 2 and payload["parent_tgid"] == expected_tgid:
            fixture_children.add(payload["tgid"])
        elif kind == 5:
            credentials = payload["credentials"]
            if scenario == "normal" or not health:
                assert credentials["state"] == "active", credentials
                assert credentials["lost"] == credentials["capture_errors"] == payload["lost"] == 0
            else:
                assert credentials["state"] == "failed" and credentials["reason"] == "capture_failure", credentials
                assert credentials["capture_errors"] > 0
                assert payload["produced"] > health[0]["produced"], "lifecycle capture stopped with credential failure"
            health.append(payload)
            if len(health) == 1:
                for pid in [os.getpid(), helper.pid]:
                    assert int(status(pid)["CapEff"], 16) == 0
                helper_status = status(helper.pid)
                assert int(helper_status["CapPrm"], 16) == int(helper_status["CapInh"], 16) == int(helper_status["CapAmb"], 16) == 0
                assert int(helper_status["NoNewPrivs"]) == 1
                trigger.touch(mode=0o600, exist_ok=False)
            if len(health) >= 4:
                break
    assert len(health) >= 4
    # Main and non-leader task both have independently paired drop and regain.
    matched = {}
    for event in events:
        identity = (event["tgid"], event["tid"], event["task_start_time_ns"])
        matched.setdefault(identity, []).append((event["before"]["euid"], event["after"]["euid"]))
    both = [identity for identity, transitions in matched.items() if transitions == [(0, 1000), (1000, 0)]]
    if scenario == "normal":
        assert len(events) >= 5, "missing real credential transitions"
        assert any(tgid == tid == expected_tgid for tgid, tid, _ in both), matched
        assert any(tgid == expected_tgid and tgid != tid for tgid, tid, _ in both), matched
    # Denied setuid(0) emits no successful gain: its child only permanently drops.
        assert any(tgid in fixture_children and transitions == [(0, 1000)]
                   for (tgid, _, _), transitions in matched.items()), matched
    else:
        assert not any(event["tgid"] == expected_tgid for event in events), "overflow invented evidence"
    send(101, {"session_id":session})
    while receive()[0] != 7:
        pass
    assert helper.wait(timeout=5) == 0
    print(json.dumps({"native_smoke_passed":True,"scenario":scenario,"kernel":platform.release(),
        "parent_uid":os.getuid(),"capabilities_dropped":True,"evidence":events,
        "last_health":health[-1],"acceptance":"partial: reentry/read-fault/namespace/de-thread/ring-loss cases pending"}, sort_keys=True))
finally:
    agent.close()
    if helper.poll() is None:
        helper.terminate()
        try:
            helper.wait(timeout=5)
        except subprocess.TimeoutExpired:
            helper.kill()
            helper.wait(timeout=5)
    # Verifier diagnostics stay in caller's private stderr log, not the JSON report.
    diagnostic = helper.stderr.read(65536)
    if helper.returncode:
        sys.stderr.buffer.write(diagnostic)
PY
