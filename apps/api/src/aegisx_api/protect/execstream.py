"""Every program start, as it happens, from the installed AegisX eBPF helper.

Polling /proc once a second cannot see a command that starts and finishes in
between two looks (`… | base64 -d | sh`, `touch -t …`): most attack one-liners
live for milliseconds. The consented helper (`aegisx realtime-enable`, installed
once with CAP_BPF/CAP_PERFMON only) reports each exec from the kernel, with the
argv captured at `sched_process_exec` — so even a 1 ms process is seen. Protect
reads that stream when the helper is present and falls back to polling alone
when it is not. No root is used here: the helper's own file capabilities do it.

Minimal client for helper protocol v1 (header ">4sHHI" + canonical JSON over an
AF_UNIX SOCK_SEQPACKET socketpair; see aegisx_agent.realtime.protocol).
"""

from __future__ import annotations

import json
import os
import queue
import socket
import struct
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from aegisx_api.protect.facts import capture_facts

HELPER_PATH = Path("/usr/libexec/aegisx/aegisx-ebpf-helper")
_HEADER = struct.Struct(">4sHHI")
_MAGIC = b"AGXR"
_VERSION = 1
_HELLO, _FORK, _EXEC, _EXIT, _HEALTH, _FATAL = 1, 2, 3, 4, 5, 6
_ACK = 100
_MAX_PACKET = _HEADER.size + 16 * 1024


@dataclass(frozen=True)
class ExecEvent:
    pid: int
    ppid: int
    uid: int
    executable: str
    argv: tuple[str, ...]
    start_boottime_ns: int
    event_monotonic: float  # time.monotonic() when received
    # Facts /proc only offers while the program lives (~1 ms), read as the event arrives:
    exe_real: str = ""  # the file that runs, links resolved ("executable" is what was asked for)
    build_argv: tuple[str, ...] = ()  # compilers only: the whole command line
    cwd: str = ""  # only for relative paths and compilers
    run_link: str = ""  # a link in a temp folder it was started through
    path_env: str = ""  # its PATH
    path_fakes: tuple[str, ...] = ()  # stand-ins for system commands in a temp PATH folder
    preload: str = ""  # library in a temp folder forced into it (LD_PRELOAD, LD_AUDIT)
    search_path: str = ""  # "LD_LIBRARY_PATH=/tmp/x" or PYTHONPATH
    search_fakes: tuple[str, ...] = ()  # files there that replace a system library
    startup: str = ""  # "BASH_ENV=/tmp/x": code in a temp folder it runs by itself first
    startup_exists: bool = False
    preload_exists: bool = False
    script_fd: str = ""  # what `/dev/fd/N`, given as the script to run, really is
    stdin_pipe: bool = False  # its input comes from another program
    held_deleted: str = ""  # `rm FILE` while the shell that runs rm keeps FILE open


def helper_usable(path: Path = HELPER_PATH) -> bool:
    if not path.is_file() or path.is_symlink() or not os.access(path, os.X_OK):
        return False
    try:
        caps = subprocess.run(["getcap", str(path)], capture_output=True, text=True,  # noqa: S603,S607
                              timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return True  # no getcap tool: try it; a failed start falls back to polling
    return "cap_bpf" in caps or not caps


class ExecStream:
    """Runs the helper and turns its EXEC records into ExecEvents on ``self.events``."""

    def __init__(self, helper: Path = HELPER_PATH,
                 react: Callable[[ExecEvent], bool] | None = None,
                 undo: Callable[[ExecEvent], None] | None = None,
                 on_fork: Callable[[int, int], None] | None = None) -> None:
        self.helper = helper
        # `react` runs on the reader thread, before the event is queued: the place to stop
        # a live attack without waiting for popups or a file scan. True = it acted;
        # `undo` is then called if the event could not be queued for the full look.
        self._react = react
        self._undo = undo
        self._on_fork = on_fork  # (child, parent), on the reader thread
        self.events: queue.Queue[ExecEvent] = queue.Queue(maxsize=50000)
        self.dropped = 0
        self.received = 0
        self.error: str | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._sock: socket.socket | None = None
        self._session: str | None = None
        self._stop = threading.Event()
        # Self-pipe: the reader thread pokes it on every event so the main loop wakes at
        # once instead of on its next tick — milliseconds matter against a live shell.
        self.wake_r, self._wake_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None and self.error is None

    def start(self, timeout: float = 10.0) -> bool:
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            os.set_inheritable(child.fileno(), True)
            self._proc = subprocess.Popen(  # noqa: S603 - fixed, consented helper path
                [str(self.helper)],
                env={"AEGISX_HELPER_FD": str(child.fileno()),
                     "AEGISX_EBPF_RING_BYTES": str(8 * 1024 * 1024),
                     "AEGISX_EBPF_HEARTBEAT_SECONDS": "5"},
                pass_fds=(child.fileno(),), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except OSError as error:
            parent.close()
            self.error = f"cannot start helper: {error}"
            return False
        finally:
            child.close()
        self._sock = parent
        parent.settimeout(timeout)
        try:
            kind, payload = self._receive()
        except (OSError, ValueError) as error:
            self.error = f"no HELLO from helper: {error}"
            self.close()
            return False
        if kind != _HELLO:
            self.error = "first helper message was not HELLO"
            self.close()
            return False
        self._session = str(payload["session_id"])
        parent.settimeout(1.0)
        threading.Thread(target=self._loop, daemon=True, name="aegisx-exec-stream").start()
        return True

    def _receive(self) -> tuple[int, dict[str, object]]:
        assert self._sock is not None  # noqa: S101 - internal invariant
        packet = self._sock.recv(_MAX_PACKET + 1)
        if not packet:
            raise ValueError("helper disconnected")
        magic, version, kind, length = _HEADER.unpack_from(packet)
        if magic != _MAGIC or version != _VERSION or length != len(packet) - _HEADER.size:
            raise ValueError("malformed helper packet")
        payload = json.loads(packet[_HEADER.size:])
        if not isinstance(payload, dict):
            raise ValueError("helper payload is not an object")
        return kind, payload

    def _ack(self, sequence: int) -> None:
        body = json.dumps({"sequence": sequence, "session_id": self._session},
                          sort_keys=True, separators=(",", ":")).encode()
        if self._sock is not None:
            self._sock.send(_HEADER.pack(_MAGIC, _VERSION, _ACK, len(body)) + body)

    def _loop(self) -> None:
        last_ack = time.monotonic()
        last_seq = 0
        acked_seq = 0  # the helper exits on a repeated ACK: only ever ACK a newer sequence
        while not self._stop.is_set():
            try:
                kind, payload = self._receive()
            except TimeoutError:
                kind, payload = 0, {}
            except (OSError, ValueError) as error:
                if not self._stop.is_set():
                    self.error = f"helper stream ended: {error}"
                return
            sequence = payload.get("sequence")
            if isinstance(sequence, int):
                last_seq = sequence
            if kind == _FATAL:
                self.error = "helper reported a fatal error"
                return
            if kind == _FORK and self._on_fork is not None:
                child, parent = payload.get("tgid"), payload.get("parent_tgid")
                if isinstance(child, int) and isinstance(parent, int) and child != parent:
                    self._on_fork(child, parent)
            if kind == _EXEC:
                self.received += 1
                event = None
                acted = False
                try:
                    pid = int(payload["tgid"])  # type: ignore[call-overload]
                    ppid = int(payload["parent_tgid"])  # type: ignore[call-overload]
                    argv = tuple(str(a) for a in payload.get("command_line") or ())  # type: ignore[attr-defined]
                    event = ExecEvent(
                        pid=pid,
                        ppid=ppid,
                        uid=int(payload["uid"]),  # type: ignore[call-overload]
                        executable=str(payload.get("executable") or ""),
                        argv=argv,
                        start_boottime_ns=int(payload["process_start_boottime_ns"]),  # type: ignore[call-overload]
                        event_monotonic=time.monotonic(),
                        **capture_facts(pid, ppid, argv,
                                        str(payload.get("executable") or "")),  # type: ignore[arg-type]
                    )
                    if self._react is not None:
                        try:
                            acted = self._react(event)
                        except Exception:  # the full look on the main loop still follows
                            acted = False
                    self.events.put_nowait(event)
                    try:
                        os.write(self._wake_w, b"!")
                    except (BlockingIOError, OSError):
                        pass  # pipe full: the loop is already awake
                except queue.Full:
                    self.dropped += 1
                    if acted and event is not None and self._undo is not None:
                        self._undo(event)
                except (KeyError, TypeError, ValueError):
                    pass
            now = time.monotonic()
            if last_seq > acked_seq and (now - last_ack > 0.5 or kind == _HEALTH):
                try:
                    self._ack(last_seq)
                    acked_seq = last_seq
                except OSError:
                    pass
                last_ack = now

    def close(self) -> None:
        self._stop.set()
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        for fd in (self.wake_r, self._wake_w):
            try:
                os.close(fd)
            except OSError:
                pass

    def clear_wake(self) -> None:
        try:
            while os.read(self.wake_r, 4096):
                pass
        except (BlockingIOError, OSError):
            pass
