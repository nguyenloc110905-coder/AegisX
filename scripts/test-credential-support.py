"""Bounded ordinary-user install proof: one private user namespace, no host UID gain.

This proves capture of a namespace credential commit, not exploitation detection.
Denied user namespaces fail closed; never request more capabilities as a fallback.
"""

import json
import os
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

HEADER = struct.Struct("!4sHHI")
FIELDS = (
    "ruid",
    "euid",
    "suid",
    "fsuid",
    "rgid",
    "egid",
    "sgid",
    "fsgid",
    "user_namespace_inum",
    "user_namespace_level",
)


def canonical(payload):
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def send(peer, kind, payload):
    body = canonical(payload)
    peer.sendall(HEADER.pack(b"AGXR", 2, kind, len(body)) + body)


def receive(peer):
    raw = peer.recv(16384 + HEADER.size + 1)
    if len(raw) < HEADER.size:
        raise RuntimeError("short helper frame")
    magic, version, kind, length = HEADER.unpack_from(raw)
    body = raw[HEADER.size :]
    if magic != b"AGXR" or version != 2 or length != len(body) or length > 16384:
        raise RuntimeError("invalid v2 helper frame")
    payload = json.loads(body)
    if not isinstance(payload, dict) or canonical(payload) != body:
        raise RuntimeError("invalid canonical payload")
    return kind, payload


def validate_helper(path):
    if not path.is_absolute() or path.is_symlink():
        raise RuntimeError("helper path is unsafe")
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("helper parent is unsafe")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("helper ownership or mode is unsafe")
    caps = os.getxattr(path, "security.capability")
    if len(caps) not in (20, 24):
        raise RuntimeError("helper capability encoding is unsupported")
    magic, low, inherited_low, high, inherited_high = struct.unpack("<IIIII", caps[:20])
    if (magic, low, inherited_low, high, inherited_high) not in (
        (0x02000001, 0, 0, 0xC0, 0),
        (0x03000001, 0, 0, 0xC0, 0),
    ):
        raise RuntimeError("helper capabilities exceed or differ from the approved set")
    if (magic == 0x02000001 and len(caps) != 20) or (
        magic == 0x03000001
        and (len(caps) != 24 or struct.unpack("<I", caps[20:])[0] != 0)
    ):
        raise RuntimeError("helper capability namespace is unsupported")


def validate_transition(data):
    for side in ("before", "after"):
        values = data[side]
        if not isinstance(values, dict) or set(values) != set(FIELDS):
            raise RuntimeError("incomplete credential snapshot")
        if any(
            type(values[key]) is not int or not 0 <= values[key] <= 2**32 - 1
            for key in FIELDS
        ):
            raise RuntimeError("invalid credential scalar")
        if (
            values["user_namespace_inum"] == 0
            or values["user_namespace_level"] > 2**31 - 1
        ):
            raise RuntimeError("invalid namespace scalar")
    for key in (
        "tgid",
        "tid",
        "process_start_time_ns",
        "task_start_time_ns",
        "kernel_entry_time_ns",
        "kernel_event_time_ns",
    ):
        if type(data[key]) is not int or not 0 <= data[key] <= 2**63 - 1:
            raise RuntimeError("invalid task identity or time")
    if not 0 < data["tgid"] <= 2**31 - 1 or not 0 < data["tid"] <= 2**31 - 1:
        raise RuntimeError("invalid task identifiers")
    if (
        not max(data["process_start_time_ns"], data["task_start_time_ns"])
        <= data["kernel_entry_time_ns"]
        <= data["kernel_event_time_ns"]
    ):
        raise RuntimeError("invalid transition time ordering")
    if (
        data["subject_scope"] != "task"
        or data["capture_method"] != "commit_creds_fexit"
        or type(data["observed_fields_version"]) is not int
        or data["observed_fields_version"] != 1
        or data["before"] == data["after"]
    ):
        raise RuntimeError("invalid credential transition labels")


def capabilities_dropped(pid):
    fields = dict(
        line.split(":", 1)
        for line in Path(f"/proc/{pid}/status").read_text().splitlines()
        if ":" in line
    )
    return (
        all(
            int(fields[key].strip(), 16) == 0
            for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")
        )
        and fields["NoNewPrivs"].strip() == "1"
    )


def prove(path):
    if os.getuid() == 0:
        raise RuntimeError("proof Python must run as an ordinary user")
    validate_helper(path)
    peer, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    peer.settimeout(3)
    helper = subprocess.Popen(
        [str(path)],
        env={
            "AEGISX_HELPER_FD": str(child.fileno()),
            "AEGISX_EBPF_HEARTBEAT_SECONDS": "1",
            "AEGISX_EBPF_CREDENTIALS": "1",
        },
        pass_fds=(child.fileno(),),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    child.close()
    target = None
    try:
        kind, hello = receive(peer)
        if (
            kind != 1
            or hello.get("protocol_version") != 2
            or hello.get("credentials")
            != {"requested": True, "state": "active", "reason": None}
        ):
            raise RuntimeError(
                "credential hooks are not active within the approved capability ceiling"
            )
        session, boot = hello["session_id"], hello["boot_id"]
        sequence = credential_count = last_credential = 0
        matched = False
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            kind, data = receive(peer)
            if (
                data.get("session_id") != session
                or type(data.get("sequence")) is not int
                or data["sequence"] != sequence + 1
            ):
                raise RuntimeError("helper session or sequence mismatch")
            sequence += 1
            if kind in (2, 3, 4, 5, 8) and data.get("boot_id") != boot:
                raise RuntimeError("helper boot mismatch")
            if kind == 8:
                validate_transition(data)
                credential_count += 1
                last_credential = sequence
                if (
                    target is not None
                    and data["tgid"] == target.pid
                    and data["tid"] == target.pid
                ):
                    before, after = data["before"], data["after"]
                    matched = (
                        before["user_namespace_inum"] != after["user_namespace_inum"]
                        and after["user_namespace_level"]
                        == before["user_namespace_level"] + 1
                        and all(before[key] == after[key] for key in FIELDS[:8])
                    )
            elif kind == 5:
                status = data["credentials"]
                if (
                    data["lost"] != 0
                    or status["state"] != "active"
                    or status["reason"] is not None
                    or status["lost"] != 0
                    or status["capture_errors"] != 0
                    or status["consumed"] != credential_count
                    or status["last_credential_sequence"] != last_credential
                ):
                    raise RuntimeError("credential proof coverage is not healthy")
                if target is None:
                    # HELLO precedes lifecycle attach; first HEALTH is the existing
                    # initialization-complete boundary for capability-drop proof.
                    if not capabilities_dropped(helper.pid):
                        raise RuntimeError("helper retained post-attach authority")
                    # Only this owned child enters a private namespace; no UID/GID
                    # maps, host files or privileged fixtures are changed.
                    target = subprocess.Popen(
                        [
                            sys.executable,
                            "-I",
                            "-B",
                            "-c",
                            "import ctypes; raise SystemExit(0 if ctypes.CDLL(None).unshare(0x10000000) == 0 else 3)",
                        ],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                elif target.poll() is not None:
                    if target.returncode != 0:
                        raise RuntimeError(
                            "unprivileged namespace proof denied; no privilege fallback"
                        )
                    if matched:
                        send(peer, 100, {"session_id": session, "sequence": sequence})
                        break
            elif kind not in (2, 3, 4):
                raise RuntimeError("unexpected helper outcome")
            send(peer, 100, {"session_id": session, "sequence": sequence})
        else:
            raise RuntimeError("native credential observation deadline exceeded")
        send(peer, 101, {"session_id": session})
        while time.monotonic() < deadline:
            kind, data = receive(peer)
            if (
                data.get("session_id") != session
                or data.get("sequence") != sequence + 1
            ):
                raise RuntimeError("shutdown session mismatch")
            sequence += 1
            if kind == 7:
                break
            if kind not in (2, 3, 4, 5, 8):
                raise RuntimeError("unexpected shutdown outcome")
            send(peer, 100, {"session_id": session, "sequence": sequence})
        else:
            raise RuntimeError("native helper shutdown deadline exceeded")
        if helper.wait(timeout=3) != 0:
            raise RuntimeError("native helper shutdown failed")
        print(
            json.dumps(
                {
                    "native_credential_proof": "passed",
                    "scenario": "owned_unprivileged_user_namespace",
                    "host_privilege_gain": False,
                }
            )
        )
    finally:
        peer.close()
        if target is not None and target.poll() is None:
            target.kill()
            target.wait(timeout=3)
        if helper.poll() is None:
            helper.kill()
            helper.wait(timeout=3)


def main():
    try:
        if len(sys.argv) != 2:
            raise RuntimeError("one absolute helper path is required")
        prove(Path(sys.argv[1]))
        return 0
    except (
        RuntimeError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        print(
            f"credential support proof failed: {type(error).__name__}: {error}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
