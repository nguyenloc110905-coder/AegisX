import asyncio
from collections.abc import Awaitable, Callable
from uuid import UUID

from aegisx_agent.events import NormalizedEvent
from aegisx_agent.local_store import LocalStoreError
from aegisx_agent.local_types import CoverageGapCategory, RecoveryMode
from aegisx_agent.realtime.protocol import HelloMessage, HelperMessage
from aegisx_agent.realtime.reconciliation import ProcessSnapshot

SESSION_ID = UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
BOOT_ID = UUID("11111111-2222-3333-4444-555555555555")


class FakeSource:
    def __init__(self, messages: list[HelperMessage | Exception]) -> None:
        self.hello = HelloMessage(
            helper_version="test",
            boot_id=BOOT_ID,
            session_id=SESSION_ID,
            supported_hooks=(
                "sched_process_fork",
                "sched_process_exec",
                "sched_process_exit",
            ),
        )
        self.messages: asyncio.Queue[HelperMessage | Exception] = asyncio.Queue()
        for message in messages:
            self.messages.put_nowait(message)
        self.acknowledged: list[int] = []
        self.stopped = False

    async def receive(self) -> HelperMessage:
        message = await self.messages.get()
        if isinstance(message, Exception):
            raise message
        return message

    async def acknowledge(self, sequence: int) -> None:
        self.acknowledged.append(sequence)

    async def stop(self) -> None:
        self.stopped = True


class HangingStopSource(FakeSource):
    def __init__(self, messages: list[HelperMessage | Exception]) -> None:
        super().__init__(messages)
        self.stop_started = asyncio.Event()

    async def stop(self) -> None:
        self.stop_started.set()
        await asyncio.Future()


class FakeStore:
    def __init__(self, *, fail_enqueue: bool = False, fail_open_gap: bool = False) -> None:
        self.fail_enqueue = fail_enqueue
        self.fail_open_gap = fail_open_gap
        self.events: list[NormalizedEvent] = []
        self.queued = asyncio.Event()
        self.opened_gaps: list[tuple[CoverageGapCategory, int | None]] = []
        self.closed_gaps: list[tuple[CoverageGapCategory, RecoveryMode]] = []

    async def enqueue_batch(self, events: list[NormalizedEvent]) -> int:
        if self.fail_enqueue:
            raise LocalStoreError("test write failure")
        self.events.extend(events)
        self.queued.set()
        return 0

    async def open_gap(self, category: CoverageGapCategory, dropped_event_count: int | None) -> int:
        if self.fail_open_gap:
            raise LocalStoreError("test gap write failure")
        self.opened_gaps.append((category, dropped_event_count))
        return len(self.opened_gaps)

    async def close_gap(self, category: CoverageGapCategory, recovery_mode: RecoveryMode) -> None:
        self.closed_gaps.append((category, recovery_mode))


class BlockingSnapshots:
    def __init__(self, result: ProcessSnapshot) -> None:
        self.result = result
        self.release = asyncio.Event()
        self.started = asyncio.Event()
        self.calls = 0

    async def __call__(self) -> ProcessSnapshot:
        self.calls += 1
        self.started.set()
        await self.release.wait()
        return self.result


class SequenceSnapshots:
    def __init__(self, results: list[ProcessSnapshot]) -> None:
        self.results = iter(results)

    async def __call__(self) -> ProcessSnapshot:
        return next(self.results)


class BlockingStore(FakeStore):
    def __init__(self) -> None:
        super().__init__()
        self.write_started = asyncio.Event()
        self.release_write = asyncio.Event()

    async def enqueue_batch(self, events: list[NormalizedEvent]) -> int:
        self.write_started.set()
        await self.release_write.wait()
        return await super().enqueue_batch(events)


def source_factory(source: FakeSource) -> Callable[[], Awaitable[FakeSource]]:
    async def create() -> FakeSource:
        return source

    return create
