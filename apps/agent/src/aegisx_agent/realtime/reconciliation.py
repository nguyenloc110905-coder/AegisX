from dataclasses import dataclass
from datetime import UTC, datetime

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

    def __post_init__(self) -> None:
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
        self._pending_started_pids: set[int] = set()

    def establish_baseline(self, snapshot: ProcessSnapshot) -> None:
        if not snapshot.complete:
            raise ValueError("cannot establish a baseline from an incomplete snapshot")
        self._baseline = {process.identity for process in snapshot.processes}

    def note_record(self, record: KernelLifecycleRecord) -> None:
        pid = record.identity.tgid
        if record.kind is KernelEventKind.FORK:
            self._pending_started_pids.add(pid)
        elif record.kind is KernelEventKind.EXIT:
            self._pending_started_pids.discard(pid)
            if self._baseline is not None:
                self._baseline = {identity for identity in self._baseline if identity[0] != pid}

    def reconcile(self, snapshot: ProcessSnapshot) -> int:
        if not snapshot.complete:
            return 0
        current = {process.identity for process in snapshot.processes}
        previous = self._baseline
        self._baseline = current
        if previous is None:
            return 0
        mismatches = 0
        for pid, _create_time in current - previous:
            if pid in self._pending_started_pids:
                self._pending_started_pids.discard(pid)
            else:
                mismatches += 1
        return mismatches
