"""Judge a command before it starts (client of ``aegisx-exec-gate``).

The root service keeps a suspicious command waiting inside ``execve`` and describes it here.
Nothing of it has run yet, so "Chặn" always works; without the service Protect goes on as
before and reacts after the start. ``judge`` runs on worker threads: the main loop may be
busy with a scan or a dialog, and the command waits at most 1 s for a first answer.
"""

from __future__ import annotations

import json
import os
import queue
import re
import socket
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from aegisx_api.protect.execstream import ExecEvent
from aegisx_api.protect.facts import (
    WORTH_SHADOWING,
    in_temp,
    search_path_facts,
    startup_facts,
    temp_path_dirs,
)
from aegisx_api.protect.procscan import (
    TEMP_PREFIXES,
    Finding,
    ProcessVerdict,
    is_bare_shell,
    pipe_feeder,
    read_proc,
    short_argv,
)

GATE_SOCKET = Path("/run/aegisx-gate/gate.sock")


@dataclass(frozen=True)
class Request:
    """One command waiting to start."""

    id: int
    pid: int
    ppid: int
    uid: int
    file: str  # what the kernel opened: the program, or the script itself
    asked: str  # the path given to execve, before links are followed
    argv: tuple[str, ...]
    env: dict[str, str] = field(default_factory=dict)
    stdin_pipe: bool = False
    shebang: str = ""

    @classmethod
    def parse(cls, data: dict[str, object]) -> Request:
        env = data.get("env")
        argv = data.get("argv")
        return cls(
            id=int(str(data["id"])), pid=int(str(data["pid"])), ppid=int(str(data["ppid"])),
            uid=int(str(data["uid"])), file=str(data.get("file") or ""),
            asked=str(data.get("asked") or ""),
            argv=tuple(short_argv([str(a) for a in argv])) if isinstance(argv, list) and argv
            else (),
            env={str(k): str(v) for k, v in env.items()} if isinstance(env, dict) else {},
            stdin_pipe=bool(data.get("stdin_pipe")), shebang=str(data.get("shebang") or ""),
        )

    def event(self) -> ExecEvent:
        """The start as the exec stream would report it a moment later."""
        exe, argv, asked = self.file, self.argv or (self.file,), self.asked
        if self.shebang:  # the kernel will run `INTERPRETER [ARG] SCRIPT ARGS…`
            words = self.shebang.strip().split(None, 1)
            argv = (*words, self.asked, *self.argv[1:])
            exe = asked = os.path.realpath(words[0]) if words else exe
        path = self.env.get("PATH", "")
        fakes = tuple(f"{folder}/{name}" for folder in temp_path_dirs(path)
                      for name in WORTH_SHADOWING if os.path.lexists(f"{folder}/{name}"))
        try:
            cwd = os.readlink(f"/proc/{self.pid}/cwd")
        except OSError:
            cwd = ""
        libraries = [path for key in ("LD_PRELOAD", "LD_AUDIT")
                     for x in re.split(r"[ :]+", self.env.get(key, ""))
                     if "/" in x and (path := in_temp(x, cwd))]
        link = os.path.normpath(asked) if asked else ""
        searched = startup_facts(self.env, exe, argv[0], cwd)
        for key in ("PYTHONPATH", "LD_LIBRARY_PATH"):
            searched.update(search_path_facts(key, self.env.get(key, ""), cwd))
        return ExecEvent(
            self.pid, self.ppid, self.uid, exe, argv, 0, time.monotonic(), exe_real=exe,
            run_link=link if link.startswith(TEMP_PREFIXES) and link != exe
            and os.path.islink(link) else "",
            path_env=path, path_fakes=fakes, stdin_pipe=self.stdin_pipe,
            preload=libraries[0] if libraries else "",
            preload_exists=bool(libraries) and os.path.exists(libraries[0]),
            **searched,  # type: ignore[arg-type]
        )


class Feeders:
    """Who fills which pipe. `curl` may be done and gone before the shell it feeds is looked
    at, so it is noted while it still waits at the gate itself."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pipes: dict[str, tuple[tuple[str, int], tuple[str, ...]]] = {}

    def note(self, request: Request) -> None:
        fed = pipe_feeder(request.argv)
        pipe = _pipe(request.pid, 1) if fed else ""
        if fed and pipe:
            with self._lock:
                self._pipes[pipe] = (fed, request.argv)
                while len(self._pipes) > 500:
                    del self._pipes[next(iter(self._pipes))]

    def of(self, pipe: str) -> tuple[tuple[str, int], tuple[str, ...]] | None:
        with self._lock:
            return self._pipes.get(pipe)


def _pipe(pid: int, fd: int) -> str:
    try:
        link = os.readlink(f"/proc/{pid}/fd/{fd}")
    except OSError:
        return ""
    return link if link.startswith("pipe:") else ""


def feeding(request: Request, feeders: Feeders | None = None,
            wait: float = 0.1) -> Finding | None:
    """`curl … | sh`: who fills the pipe this bare shell is about to read? The shell may be
    first to start, so give its neighbour a moment to become `curl`."""
    if not request.stdin_pipe or not is_bare_shell(request.argv):
        return None
    pipe = _pipe(request.pid, 0)
    deadline = time.monotonic() + wait
    while True:
        noted = feeders.of(pipe) if feeders and pipe else None
        if noted:
            return Finding(noted[0][0], noted[0][1], "behavior",
                           f"{' '.join(noted[1])[:100]} | {' '.join(request.argv)}")
        undecided = False
        parent = read_proc(request.ppid)
        for pid in _children(request.ppid):
            info = read_proc(pid) if pid != request.pid else None
            if info is None or not info.argv:
                continue
            fed = pipe_feeder(tuple(info.argv))
            if fed:
                return Finding(fed[0], fed[1], "behavior",
                               f"{' '.join(info.argv)[:100]} | {' '.join(request.argv)}")
            undecided |= parent is not None and info.argv == parent.argv  # not started yet
        if not undecided or time.monotonic() > deadline:
            return None
        time.sleep(0.005)


def _children(pid: int) -> list[int]:
    out: list[int] = []
    try:
        for task in os.listdir(f"/proc/{pid}/task"):
            out += [int(x) for x in
                    Path(f"/proc/{pid}/task/{task}/children").read_text().split()]
    except (OSError, ValueError):
        pass
    return out


class GateClient:
    """Connection to the gate; reconnects by itself, harmless when there is none."""

    def __init__(self, judge: Callable[[Request], ProcessVerdict | None],
                 path: Path = GATE_SOCKET) -> None:
        self._judge = judge
        self._path = path
        self._socket: socket.socket | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.connected = False
        self.held: queue.Queue[tuple[Request, ProcessVerdict]] = queue.Queue()
        self.gone: queue.Queue[int] = queue.Queue()  # held commands that ended by themselves
        self._judging: dict[int, float] = {}  # request id -> when it came in
        self.slow = 0
        self.wake_r, self._wake_w = os.pipe()
        os.set_blocking(self.wake_r, False)
        os.set_blocking(self._wake_w, False)

    def start(self) -> None:
        threading.Thread(target=self._run, name="aegisx-gate", daemon=True).start()
        threading.Thread(target=self._ask_for_time, name="aegisx-gate-time", daemon=True).start()

    def _ask_for_time(self) -> None:
        """A long command or a busy computer must not let a start through unjudged. The gate
        grants the extra time once, so a Protect that hangs still cannot keep it waiting."""
        while not self._stop.wait(0.1):
            now = time.monotonic()
            for request_id, since in list(self._judging.items()):
                if now - since > 0.2 and self._judging.pop(request_id, None) is not None:
                    self.slow += 1
                    self.answer(request_id, "wait")

    def answer(self, request_id: int, do: str, **extra: object) -> bool:
        line = json.dumps({"id": request_id, "do": do, **extra}) + "\n"
        with self._lock:
            if self._socket is None:
                return False
            try:
                self._socket.sendall(line.encode())
                return True
            except OSError:
                return False

    def clear_wake(self) -> None:
        try:
            while os.read(self.wake_r, 4096):
                pass
        except OSError:
            pass

    def close(self) -> None:
        self._stop.set()
        with self._lock:
            if self._socket is not None:
                try:
                    self._socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _wake(self) -> None:
        try:
            os.write(self._wake_w, b"!")
        except OSError:
            pass

    def _run(self) -> None:
        with ThreadPoolExecutor(4, thread_name_prefix="aegisx-judge") as pool:
            while not self._stop.is_set():
                try:
                    link = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    link.connect(str(self._path))
                except OSError:
                    link.close()
                    self._stop.wait(3)
                    continue
                with self._lock:
                    self._socket = link
                self.connected = True
                try:
                    with link.makefile("r", encoding="utf-8", errors="replace") as lines:
                        for line in lines:
                            self._received(line, pool)
                except OSError:
                    pass
                finally:
                    self.connected = False
                    with self._lock:
                        self._socket = None
                    link.close()
                self._stop.wait(0.5)

    def _received(self, line: str, pool: ThreadPoolExecutor) -> None:
        try:
            data = json.loads(line)
            if data.get("gone"):
                self.gone.put(int(data["id"]))
                self._wake()
                return
            request = Request.parse(data)
        except (ValueError, KeyError, TypeError, AttributeError):
            return
        self._judging[request.id] = time.monotonic()
        pool.submit(self._decide, request)

    def _decide(self, request: Request) -> None:
        try:
            verdict = self._judge(request)
        except Exception:  # a broken rule must not keep programs from starting
            verdict = None
        self._judging.pop(request.id, None)
        if verdict is None:
            self.answer(request.id, "allow")
        elif self.answer(request.id, "hold", refuse_if_lost=verdict.score >= 90):
            self.held.put((request, verdict))
            self._wake()
