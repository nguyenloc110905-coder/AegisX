"""Pinned unprivileged procfs observation, never installed sandbox acceptance.

No root command, target mutation, namespace entry or FD-target read is permitted.
Budget checks reject late observations; callers needing a hard cancellation bound
must additionally own a bounded outer worker (kernel syscalls can themselves block).
"""

import ctypes
import math
import os
import platform
import select
import stat
import sys
from contextlib import ExitStack
from time import monotonic

from aegisx_launcher.persistence_process_proof import (
    KernelSample,
    ProcessEvidence,
    ProcessProofError,
    _fields,
    _identity,
)

_LIMIT = 65536
_PROCFS = 0x9FA0
_NSFS = 0x6E736673
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_REGULAR = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC


class _Statfs(ctypes.Structure):
    # Linux x86_64 statfs ABI; other platforms are explicitly unsupported.
    _fields_ = [
        ("kind", ctypes.c_long),
        ("block_size", ctypes.c_long),
        ("counts", ctypes.c_ulong * 5),
        ("fsid", ctypes.c_int * 2),
        ("name_length", ctypes.c_long),
        ("fragment_size", ctypes.c_long),
        ("flags", ctypes.c_long),
        ("spare", ctypes.c_long * 4),
    ]


def _require_filesystem(fd: int, kind: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.fstatfs
    call.argtypes = [ctypes.c_int, ctypes.POINTER(_Statfs)]
    call.restype = ctypes.c_int
    result = _Statfs()
    if call(fd, ctypes.byref(result)) != 0 or result.kind != kind:
        raise ProcessObservationError("unexpected kernel metadata filesystem")


class ProcessObservationError(ValueError):
    """A complete, current process observation could not be obtained."""


class _Reader:
    def __init__(self, stack: ExitStack, pid: int, start: int, group: str, deadline: float) -> None:
        self.stack, self.pid, self.start, self.group, self.deadline = (
            stack,
            pid,
            start,
            group,
            deadline,
        )
        self.pidfd = os.pidfd_open(pid, 0)
        stack.callback(os.close, self.pidfd)
        self.poller = select.poll()
        self.poller.register(self.pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        self.check()
        root = self.open("/proc", _DIRECTORY)
        # Bind the pidfd's kernel-translated PID to THIS procfs view before
        # opening its numeric directory; a different proc PID namespace must
        # never silently join metadata from another process.
        self.own_info = self.open("self/fdinfo", _DIRECTORY, parent=root)
        self.bind()
        self.proc = self.open(str(pid), _DIRECTORY, parent=root)
        self.check_identity(self.read(self.proc, "stat"))
        self.ns = self.open("ns", _DIRECTORY, parent=self.proc)
        self.fds = self.open("fd", _DIRECTORY, parent=self.proc)
        self.info = self.open("fdinfo", _DIRECTORY, parent=self.proc)
        self.namespaces: dict[str, int] = {}
        for name in ("user", "pid", "mnt", "net"):
            # Only these kernel namespace magic links may be followed. The
            # resulting nsfs handles stay pinned until BOTH samples complete.
            fd = self.open(name, os.O_RDONLY | os.O_CLOEXEC, parent=self.ns, kind=_NSFS)
            self.namespaces[name] = os.fstat(fd).st_ino
        self.links()

    def check(self) -> None:
        if monotonic() >= self.deadline:
            raise ProcessObservationError("process observation budget exceeded")
        if self.poller.poll(0):
            raise ProcessObservationError("observed process exited or became unavailable")

    def open(self, path: str, flags: int, *, parent: int | None = None, kind: int = _PROCFS) -> int:
        self.check()
        fd = os.open(path, flags, dir_fd=parent)
        self.stack.callback(os.close, fd)
        _require_filesystem(fd, kind)
        self.check()
        return fd

    def read(self, parent: int, name: str) -> str:
        self.check()
        fd = os.open(name, _REGULAR, dir_fd=parent)
        try:
            _require_filesystem(fd, _PROCFS)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ProcessObservationError("unexpected process metadata type")
            data = bytearray()
            while True:
                self.check()
                part = os.read(fd, min(8192, _LIMIT + 1 - len(data)))
                self.check()
                data.extend(part)
                if len(data) > _LIMIT:
                    raise ProcessObservationError("process metadata exceeds bound")
                if not part:
                    break
            result = data.decode("utf-8")
            if not result or "\0" in result:
                raise ProcessObservationError("missing or invalid process metadata")
            return result
        finally:
            os.close(fd)

    def check_identity(self, raw: str) -> tuple[int, int, int]:
        identity = _identity(raw)
        if (identity[0], identity[2]) != (self.pid, self.start):
            raise ProcessObservationError("process incarnation changed or was not selected")
        self.check()
        return identity

    def bind(self) -> None:
        fields = _fields(self.read(self.own_info, str(self.pidfd)), frozenset({"Pid"}))
        if fields["Pid"] != str(self.pid):
            raise ProcessObservationError("pidfd and procfs process identity disagree")
        self.check()

    def links(self) -> tuple[tuple[str, str], ...]:
        result = []
        for name, inode in self.namespaces.items():
            self.check()
            target = os.readlink(name, dir_fd=self.ns)
            self.check()
            if target != f"{name}:[{inode}]":
                raise ProcessObservationError("process namespace changed during observation")
            result.append((name, target))
        return tuple(result)

    def inventory(self) -> None:
        self.check()
        found = False
        with os.scandir(self.fds) as entries:
            for entry in entries:
                self.check()
                if entry.name != "3" or found:
                    raise ProcessObservationError("unexpected outside descriptor inventory")
                found = True
        if not found:
            raise ProcessObservationError("missing retained descriptor")
        self.check()

    def target(self) -> str:
        self.check()
        result = os.readlink("3", dir_fd=self.fds)
        self.check()
        if not 0 < len(result) <= 4096:
            raise ProcessObservationError("invalid descriptor target metadata")
        return result

    def sample(self) -> KernelSample:
        first = self.read(self.proc, "stat")
        before = self.check_identity(first)
        status = self.read(self.proc, "status")
        group = self.read(self.proc, "cgroup")
        if group != f"0::{self.group}\n":
            raise ProcessObservationError("process cgroup differs from selection")
        namespaces = self.links()
        self.inventory()
        target = self.target()  # Never open/follow the process's retained FD.
        info = self.read(self.info, "3")
        if self.target() != target:
            raise ProcessObservationError("retained descriptor changed during observation")
        self.inventory()
        if self.check_identity(self.read(self.proc, "stat")) != before:
            raise ProcessObservationError("process relationship changed during observation")
        if self.links() != namespaces:
            raise ProcessObservationError("namespace inventory changed during observation")
        return KernelSample(first, status, group, namespaces, ((3, target),), info)


def _validate_selection(
    pid: int,
    *,
    expected_start_ticks: int,
    expected_cgroup: str,
    deadline: float,
) -> None:
    now = monotonic()
    if (
        sys.platform != "linux"
        or platform.machine() != "x86_64"
        or ctypes.sizeof(ctypes.c_long) != 8
        or ctypes.sizeof(ctypes.c_void_p) != 8
        or ctypes.sizeof(_Statfs) != 120
        or not hasattr(os, "pidfd_open")
    ):
        raise ProcessObservationError("kernel observation profile is unsupported")
    uid, gid = os.getuid(), os.getgid()
    if (
        uid == 0
        or uid != os.geteuid()
        or gid != os.getegid()
        or os.getresuid() != (uid, uid, uid)
        or os.getresgid() != (gid, gid, gid)
    ):
        raise ProcessObservationError("editable Python observer must remain unprivileged")
    if (
        type(pid) is not int
        or not 0 < pid < 2**31
        or type(expected_start_ticks) is not int
        or not 0 < expected_start_ticks < 2**64
        or not isinstance(expected_cgroup, str)
        or not expected_cgroup.startswith("/")
        or len(expected_cgroup) > 4096
        or any(ord(c) < 32 for c in expected_cgroup)
        or type(deadline) not in {int, float}
        or not now < deadline <= now + 2
        or not math.isfinite(deadline)
    ):
        raise ProcessObservationError("invalid process selection or observation budget")


def capture_process_evidence(
    pid: int,
    *,
    expected_start_ticks: int,
    expected_cgroup: str,
    deadline: float,
) -> ProcessEvidence:
    """Capture two samples for an already selected process, without escalation.

    The caller must independently establish owned service/executable identity.
    A PermissionError is refusal, never permission to retry as root or return a
    partial observation. This function is not a full sandbox proof callback.
    """
    _validate_selection(
        pid,
        expected_start_ticks=expected_start_ticks,
        expected_cgroup=expected_cgroup,
        deadline=deadline,
    )
    try:
        with ExitStack() as stack:
            reader = _Reader(stack, pid, expected_start_ticks, expected_cgroup, deadline)
            before = reader.sample()
            after = reader.sample()
            if (
                _identity(before.stat) != _identity(after.stat)
                or before.namespaces != after.namespaces
            ):
                raise ProcessObservationError("process boundary changed during capture")
            reader.bind()
            reader.check()
            return ProcessEvidence(before, after)
    except (OSError, UnicodeError, ProcessProofError):
        raise ProcessObservationError("kernel process metadata unavailable or invalid") from None
