from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from aegisx_agent.realtime.provenance import ExecFileProvenance


class KernelEventKind(StrEnum):
    FORK = "fork"
    EXEC = "exec"
    EXIT = "exit"


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    boot_id: UUID
    tgid: int
    process_start_boottime_ns: int

    def __post_init__(self) -> None:
        if self.tgid <= 0:
            raise ValueError("tgid must be positive")
        if self.process_start_boottime_ns < 0:
            raise ValueError("process start boottime must be non-negative")


@dataclass(frozen=True, slots=True)
class KernelLifecycleRecord:
    kind: KernelEventKind
    identity: ProcessIdentity
    event_boottime_ns: int
    pid: int
    parent_tgid: int
    uid: int
    comm: str
    executable: str | None = None
    exit_code: int | None = None
    signal: int | None = None
    exec_file_provenance: ExecFileProvenance | None = None
    # argv captured in-kernel at sched_process_exec (bprm), so it rides with the
    # exec event rather than depending on a racy post-exec /proc read. Empty for
    # fork/exit and when the kernel could not read the arg pages.
    command_line: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.pid <= 0 or self.pid != self.identity.tgid:
            raise ValueError("kernel lifecycle record must describe a process leader")
        if self.parent_tgid < 0:
            raise ValueError("parent tgid must be non-negative")
        if self.uid < 0:
            raise ValueError("uid must be non-negative")
        if self.event_boottime_ns < self.identity.process_start_boottime_ns:
            raise ValueError("event boottime must not precede process start")
        if not self.comm or len(self.comm) > 256:
            raise ValueError("comm must contain 1 to 256 characters")
        if self.executable is not None and len(self.executable) > 4096:
            raise ValueError("executable must not exceed 4096 characters")
        if self.kind is KernelEventKind.EXEC and not self.executable:
            raise ValueError("exec evidence requires a non-empty executable")
        if self.exec_file_provenance is not None and self.kind is not KernelEventKind.EXEC:
            raise ValueError("file context belongs only to exec evidence")
        if self.signal is not None and self.signal < 0:
            raise ValueError("signal must be non-negative")
