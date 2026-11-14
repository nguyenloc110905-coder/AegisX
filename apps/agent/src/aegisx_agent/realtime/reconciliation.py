from dataclasses import dataclass
from datetime import UTC, datetime
from math import isfinite

from aegisx_agent.events import Observation
from aegisx_agent.realtime.types import KernelEventKind, KernelLifecycleRecord


@dataclass(frozen=True, slots=True)
class PollingProcess:
    pid: int
    create_time: float
    ppid: int
    name: str
    executable: str | None
    user: str | None
    command_line: tuple[str, ...]
    command_line_complete: bool = False

    def __post_init__(self) -> None:
        if self.pid <= 0 or self.create_time < 0:
            raise ValueError("polling process identity requires positive pid and create_time")
        if self.ppid < 0:
            raise ValueError("parent pid must be non-negative")
        if not self.name:
            raise ValueError("process name must not be empty")

    @property
    def identity(self) -> tuple[int, float]:
        return (self.pid, self.create_time)

    @property
    def started_at(self) -> str:
        return datetime.fromtimestamp(self.create_time, tz=UTC).isoformat()


@dataclass(frozen=True, slots=True)
class ProcessSnapshot:
    processes: tuple[PollingProcess, ...]
    complete: bool
    polling_boot_time: float | None = None
    clock_ticks: int = 100

    def __post_init__(self) -> None:
        if self.clock_ticks <= 0:
            raise ValueError("snapshot clock_ticks must be positive")
        if self.polling_boot_time is not None and (
            not isfinite(self.polling_boot_time) or self.polling_boot_time < 0
        ):
            raise ValueError("snapshot polling_boot_time must be finite and non-negative")
        identities = [process.identity for process in self.processes]
        if len(identities) != len(set(identities)):
            raise ValueError("process snapshot contains duplicate identities")


class PollingReconciler:
    def __init__(self, max_events: int = 40) -> None:
        if max_events < 1:
            raise ValueError("max_events must be positive")
        self._max_events = max_events
        self._baseline: dict[tuple[int, float], PollingProcess] | None = None

    def establish_baseline(self, snapshot: ProcessSnapshot) -> None:
        if not snapshot.complete:
            raise ValueError("cannot establish a baseline from an incomplete snapshot")
        self._baseline = {process.identity: process for process in snapshot.processes}

    def observe(self, snapshot: ProcessSnapshot) -> tuple[Observation, ...]:
        if not snapshot.complete:
            return ()
        current = {process.identity: process for process in snapshot.processes}
        previous = self._baseline
        self._baseline = current
        if previous is None:
            return ()
        started = sorted(current.keys() - previous.keys())
        exited = sorted(previous.keys() - current.keys())
        observations: list[Observation] = []
        for identity in started:
            process = current[identity]
            observations.append(
                Observation(
                    event_type="process.started",
                    source="process_collector",
                    data={
                        "pid": process.pid,
                        "ppid": process.ppid,
                        "name": process.name,
                        "executable": process.executable,
                        "user": process.user,
                        "command_line": list(process.command_line),
                        "started_at": process.started_at,
                    },
                )
            )
        for identity in exited:
            process = previous[identity]
            observations.append(
                Observation(
                    event_type="process.exited",
                    source="process_collector",
                    data={"pid": process.pid, "started_at": process.started_at},
                )
            )
        return tuple(observations[: self._max_events])


class RealtimeSnapshotReconciler:
    def __init__(self) -> None:
        self._baseline: set[tuple[int, float]] | None = None
        self._pending_starts: dict[int, set[int]] = {}
        self._pending_exits: set[tuple[int, int]] = set()

    def establish_baseline(self, snapshot: ProcessSnapshot) -> None:
        if not snapshot.complete:
            raise ValueError("cannot establish a baseline from an incomplete snapshot")
        self._baseline = {process.identity for process in snapshot.processes}

    def note_record(self, record: KernelLifecycleRecord) -> None:
        pid = record.identity.tgid
        started_ns = record.identity.process_start_boottime_ns
        if record.kind is KernelEventKind.FORK:
            self._pending_starts.setdefault(pid, set()).add(started_ns)
        elif record.kind is KernelEventKind.EXIT:
            # A scan can include a process sampled before its EXIT was consumed
            # (including a zombie). Keep evidence until that scan is reconciled.
            self._pending_exits.add((pid, started_ns))

    def reconcile(self, snapshot: ProcessSnapshot) -> int:
        if not snapshot.complete:
            return 0
        current = {process.identity for process in snapshot.processes}
        previous = self._baseline
        self._baseline = current
        if previous is None:
            return 0
        mismatches = 0
        for pid, create_time in current - previous:
            # Linux psutil create_time is btime + /proc starttime / CLK_TCK.
            # Compare in that same quantized boot-clock domain, not wall-clock
            # projection or PID alone. Missing/ambiguous identity fails closed.
            starts = self._pending_starts.get(pid, set())
            matching = []
            if snapshot.polling_boot_time is not None:
                ticks = round((create_time - snapshot.polling_boot_time) * snapshot.clock_ticks)
                matching = [
                    ns for ns in starts if ns * snapshot.clock_ticks // 1_000_000_000 == ticks
                ]
            if len(matching) == 1:
                starts.remove(matching[0])
            else:
                mismatches += 1
        for pid, started_ns in self._pending_exits:
            self._pending_starts.get(pid, set()).discard(started_ns)
        self._pending_starts = {
            pid: starts for pid, starts in self._pending_starts.items() if starts
        }
        self._pending_exits.clear()
        return mismatches
