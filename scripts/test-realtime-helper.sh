#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 /absolute/path/to/aegisx-ebpf-helper" >&2
    exit 2
fi

helper=$1
case "$helper" in
    /*) ;;
    *) echo "refusing relative helper path" >&2; exit 2 ;;
esac
if [ -L "$helper" ] || [ ! -f "$helper" ] || [ ! -x "$helper" ]; then
    echo "helper must be an executable regular non-symlink file" >&2
    exit 2
fi
if [ ! -r /sys/kernel/btf/vmlinux ]; then
    echo "kernel BTF is unavailable; realtime helper test is unsupported" >&2
    exit 3
fi
if ! command -v getcap >/dev/null 2>&1; then
    echo "getcap is required for capability preflight" >&2
    exit 3
fi

capabilities=$(getcap -n "$helper" || true)
case "$capabilities" in
    *cap_bpf*cap_perfmon*|*cap_perfmon*cap_bpf*) ;;
    *) echo "helper lacks required cap_bpf and cap_perfmon file capabilities" >&2; exit 3 ;;
esac
case "$capabilities" in
    *cap_sys_admin*) echo "refusing helper with broad cap_sys_admin" >&2; exit 3 ;;
esac

python3 - "$helper" <<'PY'
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

MAGIC = b"AGXR"
HEADER = struct.Struct("!4sHHI")
ACK = 100
SHUTDOWN_REQUEST = 101
HELLO = 1
FORK, EXEC, EXIT, HEALTH, FATAL, SHUTDOWN_ACK = range(2, 8)


def canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def packet(message_type, payload):
    body = canonical(payload)
    return HEADER.pack(MAGIC, 1, message_type, len(body)) + body


def receive(connection):
    raw = connection.recv(16 * 1024 + HEADER.size + 1)
    if len(raw) < HEADER.size:
        raise RuntimeError("short helper packet")
    magic, version, message_type, length = HEADER.unpack_from(raw)
    body = raw[HEADER.size:]
    if magic != MAGIC or version != 1 or length != len(body) or length > 16 * 1024:
        raise RuntimeError("invalid helper packet header")
    payload = json.loads(body)
    if canonical(payload) != body:
        raise RuntimeError("non-canonical helper payload")
    return message_type, payload


def capability_mask(pid):
    with open(f"/proc/{pid}/status", encoding="ascii") as status:
        for line in status:
            if line.startswith("CapEff:"):
                return int(line.split()[1], 16)
    raise RuntimeError("CapEff was not present")


def process_resources(pid):
    with open(f"/proc/{pid}/stat", encoding="ascii") as stat_file:
        fields = stat_file.read().rsplit(")", 1)[1].split()
        cpu_ticks = int(fields[11]) + int(fields[12])
    rss_kib = 0
    with open(f"/proc/{pid}/status", encoding="ascii") as status:
        for line in status:
            if line.startswith("VmRSS:"):
                rss_kib = int(line.split()[1])
                break
    return cpu_ticks, rss_kib


agent, child_socket = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
agent.settimeout(12)
os.set_inheritable(child_socket.fileno(), True)
helper = subprocess.Popen(
    [sys.argv[1]],
    env={
        "AEGISX_EBPF_HEARTBEAT_SECONDS": "1",
        "AEGISX_EBPF_RING_BYTES": str(1024 * 1024),
        "AEGISX_HELPER_FD": str(child_socket.fileno()),
    },
    pass_fds=(child_socket.fileno(),),
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
child_socket.close()
try:
    message_type, hello = receive(agent)
    if message_type != HELLO:
        raise RuntimeError("first helper packet was not HELLO")
    session_id = hello["session_id"]

    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        message_type, first_health = receive(agent)
        if message_type == FATAL:
            raise RuntimeError(f"helper failed: {first_health['category']}")
        if "sequence" in first_health:
            agent.sendall(packet(ACK, {"sequence": first_health["sequence"], "session_id": session_id}))
        if message_type == HEALTH:
            break
    else:
        raise RuntimeError("helper did not emit initial HEALTH")
    if first_health["lost"] != 0:
        raise RuntimeError("first HEALTH already reported ring loss")
    if capability_mask(os.getpid()) != 0 or capability_mask(helper.pid) != 0:
        raise RuntimeError("agent/helper retained effective capabilities after attach")

    target = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import threading; t=threading.Thread(target=lambda: None); t.start(); t.join()",
        ]
    )
    target_pid = target.pid
    target.wait(timeout=5)

    matches = {}
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and set(matches) != {FORK, EXEC, EXIT}:
        message_type, payload = receive(agent)
        if message_type == FATAL:
            raise RuntimeError(f"helper failed: {payload['category']}")
        if "sequence" in payload:
            agent.sendall(packet(ACK, {"sequence": payload["sequence"], "session_id": session_id}))
        if message_type in {FORK, EXEC, EXIT}:
            if payload["pid"] != payload["tgid"]:
                raise RuntimeError("thread lifecycle escaped the process-leader filter")
            if payload["pid"] == target_pid:
                matches[message_type] = payload

    if set(matches) != {FORK, EXEC, EXIT}:
        raise RuntimeError(f"missing target lifecycle messages: {sorted(matches)}")
    identities = {
        (item["boot_id"], item["tgid"], item["process_start_boottime_ns"])
        for item in matches.values()
    }
    if len(identities) != 1:
        raise RuntimeError("fork/exec/exit did not preserve one process identity")
    if not matches[EXEC].get("executable"):
        raise RuntimeError("exec evidence omitted its bounded executable")

    cpu_before, _ = process_resources(helper.pid)
    produced_before = first_health["produced"]
    for _ in range(128):
        subprocess.run(
            ["/bin/true"],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    deadline = time.monotonic() + 15
    pressure_health = None
    while time.monotonic() < deadline:
        message_type, payload = receive(agent)
        if message_type == FATAL:
            raise RuntimeError(f"helper failed under bounded load: {payload['category']}")
        if "sequence" in payload:
            agent.sendall(packet(ACK, {"sequence": payload["sequence"], "session_id": session_id}))
        if message_type == HEALTH and payload["produced"] >= produced_before + 128 * 3:
            pressure_health = payload
            break
    if pressure_health is None:
        raise RuntimeError("bounded fork/exec load was not fully observed")
    if pressure_health["lost"] != 0:
        raise RuntimeError("bounded fork/exec load caused ring-buffer loss")
    cpu_after, rss_kib = process_resources(helper.pid)
    cpu_seconds = (cpu_after - cpu_before) / os.sysconf("SC_CLK_TCK")
    if cpu_seconds > 5 or rss_kib > 128 * 1024:
        raise RuntimeError(f"helper resource bound exceeded: cpu={cpu_seconds}s rss={rss_kib}KiB")

    agent.sendall(packet(SHUTDOWN_REQUEST, {"session_id": session_id}))
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        message_type, payload = receive(agent)
        if message_type == SHUTDOWN_ACK:
            break
        if "sequence" in payload:
            agent.sendall(packet(ACK, {"sequence": payload["sequence"], "session_id": session_id}))
    else:
        raise RuntimeError("helper did not acknowledge shutdown")
    if helper.wait(timeout=5) != 0:
        raise RuntimeError("helper returned failure after shutdown acknowledgement")

    kill_agent, kill_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    kill_agent.settimeout(12)
    os.set_inheritable(kill_child.fileno(), True)
    killed_helper = subprocess.Popen(
        [sys.argv[1]],
        env={
            "AEGISX_EBPF_HEARTBEAT_SECONDS": "1",
            "AEGISX_EBPF_RING_BYTES": str(1024 * 1024),
            "AEGISX_HELPER_FD": str(kill_child.fileno()),
        },
        pass_fds=(kill_child.fileno(),),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    kill_child.close()
    try:
        if receive(kill_agent)[0] != HELLO:
            raise RuntimeError("kill-proof helper omitted HELLO")
        while True:
            message_type, payload = receive(kill_agent)
            if message_type == FATAL:
                raise RuntimeError(f"kill-proof helper failed: {payload['category']}")
            if message_type == HEALTH:
                break
        if capability_mask(killed_helper.pid) != 0:
            raise RuntimeError("kill-proof helper retained effective capabilities")
        killed_helper.kill()
        if killed_helper.wait(timeout=5) != -9:
            raise RuntimeError("forced helper kill returned an unexpected status")
        if kill_agent.recv(1) != b"":
            raise RuntimeError("forced helper kill did not close the private socket")
    finally:
        kill_agent.close()
        if killed_helper.poll() is None:
            killed_helper.kill()
            killed_helper.wait(timeout=5)

    print(
        f"realtime helper proof passed for pid={target_pid}; "
        f"load=128 processes cpu={cpu_seconds:.3f}s rss={rss_kib}KiB forced-kill=ok"
    )
finally:
    agent.close()
    if helper.poll() is None:
        helper.terminate()
        helper.wait(timeout=5)
PY
