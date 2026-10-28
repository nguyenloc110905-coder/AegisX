#!/bin/sh
# Native proof only; the caller starts credential_fixture.c as guest root first.
set -eu
if [ "$#" -ne 3 ] || [ "$1" != /usr/libexec/aegisx/aegisx-ebpf-helper ]; then
    echo "usage: $0 /usr/libexec/aegisx/aegisx-ebpf-helper ROOT_FIXTURE_PID SCENARIO (disposable VM only)" >&2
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
import signal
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
assert scenario in {"normal", "extended", "overflow", "reentry", "read-fault", "unsupported", "ring-loss", "pid-reuse"}
metadata = helper_path.lstat()
assert stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
assert not metadata.st_mode & 0o022
caps = subprocess.check_output(["getcap", "-n", str(helper_path)], text=True).strip().split()
assert caps == [str(helper_path), "cap_perfmon,cap_bpf=ep"], caps
trigger = Path.home() / "credential-lab" / "trigger"
assert not trigger.exists(), "stale fixture trigger: use a fresh test directory"
task_marker = trigger.with_name("task-start-ns")
assert not task_marker.exists(), "stale task marker"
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

def resources(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12]), int(status(pid)["VmHWM"].split()[0])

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
lifecycles = []
last_lifecycle_sequence = last_credential_sequence = 0
lifecycle_count = credential_count = 0
failure_seen = False
failed_heartbeats = 0
previous_sequence = 0
cpu_start = None
try:
    kind, hello = receive()
    expected_hello = {"requested":True,"state":"active","reason":None}
    if scenario == "unsupported":
        expected_hello = {"requested":True,"state":"unavailable","reason":"unsupported"}
    assert kind == 1 and hello["credentials"] == expected_hello, hello
    session = hello["session_id"]
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        kind, payload = receive()
        sequence = payload["sequence"]
        assert sequence == previous_sequence + 1
        previous_sequence = sequence
        assert payload["session_id"] == session
        send(100, {"session_id":session, "sequence":sequence})
        if kind == 8:
            credential_count += 1
            last_credential_sequence = sequence
            assert payload["before"] != payload["after"]
            assert payload["task_start_time_ns"] <= payload["kernel_entry_time_ns"] <= payload["kernel_event_time_ns"]
            events.append(payload)
            if scenario == "reentry" and payload["tgid"] == expected_tgid:
                target_events = [e for e in events if e["tgid"] == expected_tgid]
                if len(target_events) == 2:
                    with task_marker.open("x", encoding="ascii") as stream:
                        stream.write(str(payload["task_start_time_ns"]))
        elif kind in {2, 3, 4}:
            lifecycle_count += 1
            last_lifecycle_sequence = sequence
            lifecycles.append({"kind": kind, **payload})
            if kind == 2 and payload["parent_tgid"] == expected_tgid:
                fixture_children.add(payload["tgid"])
        elif kind == 5:
            credentials = payload["credentials"]
            assert payload["consumed"] == lifecycle_count, "credential traffic changed lifecycle count"
            assert payload["last_lifecycle_sequence"] == last_lifecycle_sequence
            assert credentials["consumed"] == credential_count
            assert credentials["last_credential_sequence"] == last_credential_sequence
            if scenario == "unsupported":
                assert credentials["state"] == "unavailable" and credentials["reason"] == "unsupported"
                assert credentials["produced"] == credentials["consumed"] == credentials["lost"] == credentials["capture_errors"] == 0
            elif scenario in {"normal", "extended", "pid-reuse"} or (not health and scenario != "read-fault"):
                assert credentials["state"] == "active", credentials
                assert credentials["lost"] == credentials["capture_errors"] == payload["lost"] == 0
            elif credentials["state"] == "failed" or failure_seen:
                expected_reason = "record_loss" if scenario == "ring-loss" else "capture_failure"
                assert credentials["state"] == "failed" and credentials["reason"] == expected_reason, credentials
                assert credentials["lost" if scenario == "ring-loss" else "capture_errors"] > 0
                failure_seen = True
                failed_heartbeats += 1
                if health:
                    assert payload["produced"] > health[0]["produced"], "lifecycle capture stopped with credential failure"
            else:
                assert credentials["state"] == "active" and credentials["capture_errors"] == 0
            health.append(payload)
            if len(health) == 1:
                for pid in [os.getpid(), helper.pid]:
                    assert int(status(pid)["CapEff"], 16) == 0
                helper_status = status(helper.pid)
                assert int(helper_status["CapPrm"], 16) == int(helper_status["CapInh"], 16) == int(helper_status["CapAmb"], 16) == 0
                assert int(helper_status["NoNewPrivs"]) == 1
                cpu_start, _ = resources(helper.pid)
                if scenario == "ring-loss":
                    os.kill(helper.pid, signal.SIGSTOP)
                trigger.touch(mode=0o600, exist_ok=False)
                if scenario == "ring-loss":
                    fixture_stat = Path(f"/proc/{expected_tgid}/stat")
                    pause_deadline = time.monotonic() + 10
                    try:
                        while time.monotonic() < pause_deadline:
                            try:
                                fields = fixture_stat.read_text().rsplit(")", 1)[1].split()
                            except FileNotFoundError:
                                break
                            if fields[0] == "Z":
                                break
                            time.sleep(0.05)
                        else:
                            raise AssertionError("bounded pressure fixture did not exit")
                    finally:
                        os.kill(helper.pid, signal.SIGCONT)
            pid_incarnations = {}
            if scenario == "pid-reuse":
                for event in events:
                    pid_incarnations.setdefault(event["tgid"], set()).add(event["process_start_time_ns"])
            reused = any(len(identities) > 1 for identities in pid_incarnations.values())
            if len(health) >= 4 and (scenario in {"normal", "extended", "unsupported"} or failed_heartbeats >= 3 or reused):
                break
    assert len(health) >= 4
    if scenario in {"overflow", "reentry", "read-fault", "ring-loss"}:
        assert failed_heartbeats >= 3, "injected failure was not reported persistently before deadline"
    # Main and non-leader task both have independently paired drop and regain.
    matched = {}
    for event in events:
        identity = (event["tgid"], event["tid"], event["task_start_time_ns"])
        matched.setdefault(identity, []).append((event["before"]["euid"], event["after"]["euid"]))
    both = [identity for identity, transitions in matched.items() if transitions == [(0, 1000), (1000, 0)]]
    if scenario in {"normal", "extended"}:
        assert len(events) >= 5, "missing real credential transitions"
        assert any(tgid == tid == expected_tgid for tgid, tid, _ in both), matched
        assert any(tgid == expected_tgid and tgid != tid for tgid, tid, _ in both), matched
    # Denied setuid(0) emits no successful gain: its child only permanently drops.
        assert any(tgid in fixture_children and transitions == [(0, 1000)]
                   for (tgid, _, _), transitions in matched.items()), matched
        if scenario == "extended":
            namespaces = [e for e in events if e["tgid"] in fixture_children
                          and e["before"]["user_namespace_level"] == 0
                          and e["after"]["user_namespace_level"] == 1]
            assert len(namespaces) == 1, "missing initial-to-child user namespace observation"
            assert namespaces[0]["before"]["euid"] == namespaces[0]["after"]["euid"] == 0
            assert namespaces[0]["before"]["user_namespace_inum"] != namespaces[0]["after"]["user_namespace_inum"]
            thread_children = [identity for identity in both if identity[0] in fixture_children and identity[0] != identity[1]]
            assert len(thread_children) == 2, "missing nonleader exec/leader-exit evidence"
            for tgid, tid, task_start in thread_children:
                task_events = [e for e in events if (e["tgid"], e["tid"], e["task_start_time_ns"]) == (tgid, tid, task_start)]
                forks = [e for e in lifecycles if e["kind"] == 2 and e["tgid"] == tgid]
                assert len(forks) == 1
                assert all(e["process_start_time_ns"] == forks[0]["process_start_boottime_ns"] for e in task_events)
            execs = [e for e in lifecycles if e["kind"] == 3 and e["tgid"] in {identity[0] for identity in thread_children}]
            assert len(execs) == 1 and execs[0]["executable"] == "/usr/bin/true", "nonleader exec did not complete"
    elif scenario == "pid-reuse":
        assert reused, "no actual PID reuse was captured"
        for (tgid, tid, _), transitions in matched.items():
            if tgid in fixture_children:
                assert tgid == tid and transitions == [(0, 1000), (1000, 0)], (tgid, tid, transitions)
    elif scenario == "reentry":
        assert [transition for identity, transition in matched.items() if identity[0] == expected_tgid] == [[(0, 1000), (1000, 0)]], matched
    else:
        assert not any(event["tgid"] == expected_tgid for event in events), "overflow invented evidence"
    cpu_end, rss_peak_kib = resources(helper.pid)
    cpu_seconds = (cpu_end - cpu_start) / os.sysconf("SC_CLK_TCK")
    assert cpu_seconds <= 5 and rss_peak_kib <= 128 * 1024, "helper process exceeded bounded-test resource budget"
    send(101, {"session_id":session})
    while receive()[0] != 7:
        pass
    assert helper.wait(timeout=5) == 0
    print(json.dumps({"native_smoke_passed":True,"scenario":scenario,"kernel":platform.release(),
        "parent_uid":os.getuid(),"capabilities_dropped":True,"evidence":events,
        "last_health":health[-1],"lifecycle_evidence":lifecycles,
        "resources":{"helper_process_cpu_seconds":cpu_seconds,"helper_peak_rss_kib":rss_peak_kib,
                     "excludes_kernel_bpf_cpu_and_map_memory":True},
        "lifecycle_attach_verified":True,"credential_attach_verified":scenario != "unsupported",
        "ack_scope":"test-parent receipt only; no journal/backend acceptance",
        "acceptance":"scenario-only, not whole feature acceptance"}, sort_keys=True))
finally:
    agent.close()
    if helper.poll() is None:
        os.kill(helper.pid, signal.SIGCONT)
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
