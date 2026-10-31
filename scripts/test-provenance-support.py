"""Ordinary-user, bounded AGXR3 proof; never backend or malware acceptance."""

import ctypes
import json
import os
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from uuid import UUID

HEADER = struct.Struct("!4sHHI")
SCALARS = {
    "version",
    "dev_major",
    "dev_minor",
    "inode",
    "file_type",
    "link_count",
    "filesystem_magic",
}


def canonical(payload):
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def send(peer, kind, payload):
    body = canonical(payload)
    if len(body) > 16384:
        raise RuntimeError("proof control exceeds bound")
    peer.sendall(HEADER.pack(b"AGXR", 3, kind, len(body)) + body)


def acknowledge(peer, session, sequence, *, shutdown=False):
    send(peer, 100, {"session_id": session, "sequence": sequence})
    if shutdown:
        send(peer, 101, {"session_id": session})


def receive(peer):
    raw = peer.recv(16397)
    if len(raw) < HEADER.size:
        raise RuntimeError("short proof frame")
    magic, version, kind, length = HEADER.unpack_from(raw)
    body = raw[HEADER.size :]
    if (
        magic != b"AGXR"
        or version != 3
        or length != len(body)
        or length > 16384
        or kind not in range(1, 8)
    ):
        raise RuntimeError("invalid AGXR3 proof frame")
    data = json.loads(body)
    if not isinstance(data, dict) or canonical(data) != body:
        raise RuntimeError("noncanonical proof payload")
    return kind, data


def bounded_text(path, maximum):
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise RuntimeError("proof oracle exceeds bound")
    return data.decode()


def kernel_device(fdinfo, mounts):
    if len(fdinfo) > 8192 or len(mounts) > 1024 * 1024:
        raise RuntimeError("mount oracle exceeds bound")
    ids = [
        line.split(":", 1)[1].strip()
        for line in fdinfo.splitlines()
        if line.startswith("mnt_id:")
    ]
    if len(ids) != 1 or not ids[0].isdigit() or int(ids[0]) == 0:
        raise RuntimeError("ambiguous held-FD mount ID")
    entries = [
        line.split()
        for line in mounts.splitlines()
        if line.split() and line.split()[0] == ids[0]
    ]
    if len(entries) != 1 or len(entries[0]) < 10 or "-" not in entries[0]:
        raise RuntimeError("ambiguous held-FD mount entry")
    values = entries[0][2].split(":")
    if len(values) != 2 or not all(v.isdigit() for v in values):
        raise RuntimeError("invalid kernel device oracle")
    major, minor = map(int, values)
    if major > 4095 or minor > 1048575:
        raise RuntimeError("kernel device oracle exceeds bound")
    return major, minor


def context_for_fd(descriptor):
    info = os.fstat(descriptor)
    major, minor = kernel_device(
        bounded_text(Path(f"/proc/self/fdinfo/{descriptor}"), 8192),
        bounded_text(Path("/proc/self/mountinfo"), 1024 * 1024),
    )
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fstatfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
    libc.fstatfs.restype = ctypes.c_int
    output = ctypes.create_string_buffer(1024)
    if libc.fstatfs(descriptor, output) != 0:
        raise RuntimeError("fstatfs oracle unavailable")
    magic = ctypes.c_long.from_buffer(output).value & (2**64 - 1)
    # Independent oracle proven on these two filesystems in Task2. Unknown
    # filesystem-specific identities are not guessed or weakened to fstat dev.
    if magic not in {0xEF53, 0x9123683E}:
        raise RuntimeError("filesystem unsupported by this native proof")
    if magic == 0xEF53 and (major, minor) != (
        os.major(info.st_dev),
        os.minor(info.st_dev),
    ):
        raise RuntimeError("ext4 device oracle disagrees with held FD")
    return {
        "version": 2,
        "state": "available",
        "reason": "none",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
        "identity_scope": "kernel_inode_superblock",
        "dev_major": major,
        "dev_minor": minor,
        "inode": info.st_ino,
        "file_type": stat.S_IFMT(info.st_mode),
        "link_count": info.st_nlink,
        "filesystem_magic": magic,
    }


def validate_context(data, expected):
    if (
        not isinstance(data, dict)
        or set(data) != set(expected)
        or any(type(data[key]) is not int for key in SCALARS)
        or data != expected
    ):
        raise RuntimeError(
            "captured metadata disagrees with independent held-FD oracle"
        )


def validate_helper(path):
    if not path.is_absolute():
        raise RuntimeError("helper must be absolute")
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("helper ancestor is unsafe")
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o6022
        or not os.access(path, os.X_OK)
    ):
        raise RuntimeError("helper ownership/mode is unsafe")
    caps = os.getxattr(path, "security.capability")
    if len(caps) not in {20, 24}:
        raise RuntimeError("helper capabilities unavailable")
    magic, low, inherit_low, high, inherit_high = struct.unpack("<IIIII", caps[:20])
    if (
        (magic, low, inherit_low, high, inherit_high)
        not in {(0x02000001, 0, 0, 0xC0, 0), (0x03000001, 0, 0, 0xC0, 0)}
        or (magic == 0x02000001 and len(caps) != 20)
        or (
            magic == 0x03000001
            and (len(caps) != 24 or struct.unpack("<I", caps[20:])[0] != 0)
        )
    ):
        raise RuntimeError("helper capability ceiling mismatch")


def dropped_capabilities(pid):
    values = dict(
        line.split(":", 1)
        for line in bounded_text(Path(f"/proc/{pid}/status"), 16384).splitlines()
        if ":" in line
    )
    return (
        all(
            int(values[key].strip(), 16) == 0
            for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")
        )
        and values["NoNewPrivs"].strip() == "1"
    )


def prove(path):
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise RuntimeError("proof Python must remain an ordinary user")
    validate_helper(path)
    fixture = Path("/usr/bin/true")
    descriptor = os.open(fixture, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    peer, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    peer.settimeout(2)
    helper = None
    subject = None
    try:
        expected = context_for_fd(descriptor)
        helper = subprocess.Popen(
            [str(path)],
            env={
                "AEGISX_HELPER_FD": str(child.fileno()),
                "AEGISX_EBPF_EXEC_PROVENANCE": "1",
                "AEGISX_EBPF_HEARTBEAT_SECONDS": "1",
            },
            pass_fds=(child.fileno(),),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        child.close()
        kind, hello = receive(peer)
        startup = {
            "requested": True,
            "state": "active",
            "capture_mode": "enriched",
            "reason": None,
        }
        if (
            kind != 1
            or hello.get("protocol_version") != 3
            or hello.get("provenance") != startup
            or hello.get("credentials", "missing") is not None
        ):
            raise RuntimeError("enriched AGXR3 startup unavailable")
        session = str(UUID(hello["session_id"]))
        boot = str(UUID(hello["boot_id"]))
        sequence = available = unknown = 0
        deadline = time.monotonic() + 20
        matched = shutting_down = False
        while time.monotonic() < deadline:
            request_shutdown = False
            try:
                kind, data = receive(peer)
            except TimeoutError:
                continue
            if (
                data.get("session_id") != session
                or type(data.get("sequence")) is not int
                or data["sequence"] != sequence + 1
            ):
                raise RuntimeError("proof session or sequence mismatch")
            sequence = data["sequence"]
            if kind in {2, 3, 4, 5} and data.get("boot_id") != boot:
                raise RuntimeError("proof boot identity changed")
            if kind == 3:
                metadata = data.get("exec_file_provenance")
                if not isinstance(metadata, dict) or metadata.get("state") not in {
                    "available",
                    "unknown",
                }:
                    raise RuntimeError("invalid enriched exec evidence")
                available += metadata["state"] == "available"
                unknown += metadata["state"] == "unknown"
                if subject is not None and data.get("pid") == subject.pid:
                    if data.get("executable") != str(fixture):
                        raise RuntimeError("proof executable evidence changed")
                    validate_context(metadata, expected)
                    if context_for_fd(descriptor) != expected:
                        raise RuntimeError("held fixture changed during proof")
                    matched = True
            elif kind == 5:
                coverage = {
                    **startup,
                    "attempted": available + unknown,
                    "available": available,
                    "unknown": unknown,
                }
                if (
                    data.get("provenance") != coverage
                    or data.get("lost") != 0
                    or data.get("credentials", "missing") is not None
                ):
                    raise RuntimeError("proof coverage incomplete or inconsistent")
                if not dropped_capabilities(helper.pid):
                    raise RuntimeError("helper did not drop attach-time capabilities")
                if subject is None:
                    subject = subprocess.Popen(
                        [str(fixture)],
                        env={},
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                elif matched and not shutting_down:
                    request_shutdown = True
                    shutting_down = True
            elif kind == 6:
                raise RuntimeError("helper reported fatal during native proof")
            elif kind == 7:
                if not shutting_down or not matched or helper.wait(timeout=3) != 0:
                    raise RuntimeError("proof shutdown incomplete")
                print(
                    "[ok] Native AGXR3 exec context matched held-FD filesystem-aware oracle; no backend persistence claim."
                )
                return
            elif kind not in {2, 4}:
                raise RuntimeError("unexpected native proof message")
            if kind in {2, 4} and "exec_file_provenance" in data:
                raise RuntimeError("non-exec metadata is forbidden")
            acknowledge(peer, session, sequence, shutdown=request_shutdown)
        raise RuntimeError("native provenance proof timed out")
    finally:
        child.close()
        peer.close()
        os.close(descriptor)
        for process in (subject, helper):
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=3)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise RuntimeError("one fixed helper path is required")
        prove(Path(sys.argv[1]))
    except (
        RuntimeError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        subprocess.TimeoutExpired,
    ) as error:
        # Bounded categories, never raw frame/telemetry or subprocess output.
        print(
            f"[failed] provenance proof: {error if isinstance(error, RuntimeError) else type(error).__name__}"
        )
        raise SystemExit(1) from None
