import asyncio
from datetime import UTC, datetime

import pytest

from aegisx_agent.local_types import CoverageGapCategory
from aegisx_agent.realtime.coordinator import (
    ProcessTelemetryCoordinator,
    RealtimeMode,
    RealtimeRequiredError,
    RealtimeState,
    RestartBackoff,
)
from aegisx_agent.realtime.normalization import ClockAnchor
from aegisx_agent.realtime.protocol import (
    FatalCategory,
    FatalMessage,
    HealthMessage,
    HelperProtocolError,
    LifecycleMessage,
)
from aegisx_agent.realtime.reconciliation import PollingProcess, ProcessSnapshot
from aegisx_agent.realtime.types import KernelEventKind, KernelLifecycleRecord, ProcessIdentity

from .fakes import (
    BOOT_ID,
    SESSION_ID,
    BlockingSnapshots,
    BlockingStore,
    FakeSource,
    FakeStore,
    HangingStopSource,
    SequenceSnapshots,
    source_factory,
)

ANCHOR = ClockAnchor(boottime_ns=0, utc=datetime(2026, 9, 28, tzinfo=UTC))


def lifecycle(sequence: int = 1) -> LifecycleMessage:
    return LifecycleMessage(
        session_id=SESSION_ID,
        sequence=sequence,
        record=KernelLifecycleRecord(
            kind=KernelEventKind.FORK,
            identity=ProcessIdentity(
                boot_id=BOOT_ID,
                tgid=42,
                process_start_boottime_ns=1_000,
            ),
            event_boottime_ns=2_000,
            pid=42,
            parent_tgid=1,
            uid=1000,
            comm="short",
        ),
    )


def health(sequence: int, *, lost: int = 0) -> HealthMessage:
    return HealthMessage(
        session_id=SESSION_ID,
        boot_id=BOOT_ID,
        sequence=sequence,
        produced=1,
        consumed=1,
        lost=lost,
        ring_size=8 * 1024 * 1024,
        heartbeat_boottime_ns=3_000,
        last_lifecycle_sequence=1,
    )


def coordinator(
    source: FakeSource,
    store: FakeStore,
    snapshots,
    *,
    mode: RealtimeMode = RealtimeMode.AUTO,
    heartbeat_seconds: float = 1,
    reconciliation_heartbeats: int = 6,
    shutdown_timeout_seconds: float = 5,
) -> ProcessTelemetryCoordinator:
    return ProcessTelemetryCoordinator(
        mode=mode,
        source_factory=source_factory(source),
        store=store,
        snapshot_provider=snapshots,
        external_device_id="device-123",
        clock_anchor=ANCHOR,
        heartbeat_seconds=heartbeat_seconds,
        restart_max_seconds=300,
        reconciliation_heartbeats=reconciliation_heartbeats,
        shutdown_timeout_seconds=shutdown_timeout_seconds,
    )


@pytest.mark.asyncio
async def test_startup_journals_and_acks_before_slow_snapshot_finishes() -> None:
    source = FakeSource([lifecycle(1), health(2)])
    store = FakeStore()
    snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
    target = coordinator(source, store, snapshots)
    stop = asyncio.Event()

    running = asyncio.create_task(target.run(stop))
    await asyncio.wait_for(store.queued.wait(), timeout=1)

    assert snapshots.release.is_set() is False
    assert source.acknowledged == [1]
    assert store.events[0].event_type == "process.started"
    snapshots.release.set()
    await asyncio.sleep(0)
    stop.set()
    await asyncio.wait_for(running, timeout=1)

    assert target.status.state is RealtimeState.STOPPING
    assert source.stopped is True


@pytest.mark.asyncio
async def test_local_append_failure_never_acks_and_enters_polling_fallback() -> None:
    source = FakeSource([lifecycle(1)])
    store = FakeStore(fail_enqueue=True)
    snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
    snapshots.release.set()
    target = coordinator(source, store, snapshots)
    stop = asyncio.Event()

    running = asyncio.create_task(target.run(stop))
    while not store.opened_gaps:
        await asyncio.sleep(0)
    stop.set()
    await asyncio.wait_for(running, timeout=1)

    assert source.acknowledged == []
    assert store.opened_gaps[0][0] is CoverageGapCategory.STORAGE_WRITE_FAILURE


@pytest.mark.asyncio
async def test_cancellation_during_store_write_never_acknowledges_and_stops_source() -> None:
    source = FakeSource([lifecycle(1)])
    store = BlockingStore()
    snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
    target = coordinator(source, store, snapshots)
    running = asyncio.create_task(target.run(asyncio.Event()))
    await asyncio.wait_for(store.write_started.wait(), timeout=1)

    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running

    assert source.acknowledged == []
    assert source.stopped is True


@pytest.mark.asyncio
async def test_gap_write_failure_does_not_mask_fallback_or_hang_shutdown() -> None:
    source = FakeSource([lifecycle(1)])
    store = FakeStore(fail_enqueue=True, fail_open_gap=True)
    snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
    snapshots.release.set()
    target = coordinator(source, store, snapshots)
    stop = asyncio.Event()
    running = asyncio.create_task(target.run(stop))

    await asyncio.sleep(0)
    stop.set()
    await asyncio.wait_for(running, timeout=1)

    assert source.acknowledged == []
    assert source.stopped is True


@pytest.mark.asyncio
async def test_shutdown_timeout_bounds_a_hung_helper() -> None:
    source = HangingStopSource([health(1)])
    store = FakeStore()
    snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
    snapshots.release.set()
    target = coordinator(source, store, snapshots, shutdown_timeout_seconds=0.01)
    stop = asyncio.Event()
    running = asyncio.create_task(target.run(stop))
    while target.status.state is not RealtimeState.REALTIME_HEALTHY:
        await asyncio.sleep(0)

    stop.set()
    await asyncio.wait_for(running, timeout=1)

    assert source.stop_started.is_set()
    assert target.status.state is RealtimeState.STOPPING


@pytest.mark.asyncio
async def test_loss_counter_increase_opens_ring_gap_and_degrades() -> None:
    source = FakeSource([health(1, lost=0), health(2, lost=3)])
    store = FakeStore()
    snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
    snapshots.release.set()
    target = coordinator(source, store, snapshots)
    stop = asyncio.Event()

    running = asyncio.create_task(target.run(stop))
    while not store.opened_gaps:
        await asyncio.sleep(0)
    stop.set()
    await asyncio.wait_for(running, timeout=1)

    assert (CoverageGapCategory.RING_BUFFER_LOSS, 3) in store.opened_gaps


@pytest.mark.asyncio
async def test_protocol_failure_and_two_missed_heartbeats_are_visible() -> None:
    for messages, expected in (
        ([health(1), HelperProtocolError("bad frame")], CoverageGapCategory.HELPER_PROTOCOL_ERROR),
        ([health(1)], CoverageGapCategory.HELPER_DISCONNECTED),
    ):
        source = FakeSource(messages)
        store = FakeStore()
        snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
        snapshots.release.set()
        target = coordinator(source, store, snapshots, heartbeat_seconds=0.01)
        stop = asyncio.Event()
        running = asyncio.create_task(target.run(stop))
        while not store.opened_gaps:
            await asyncio.sleep(0)
        stop.set()
        await asyncio.wait_for(running, timeout=1)
        assert store.opened_gaps[0][0] is expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("fatal_category", "gap_category"),
    [
        ("PERMISSION_DENIED", CoverageGapCategory.REALTIME_PERMISSION_DENIED),
        ("UNSUPPORTED", CoverageGapCategory.REALTIME_UNSUPPORTED),
        ("BPF_LOAD_FAILED", CoverageGapCategory.REALTIME_START_FAILURE),
        ("BPF_ATTACH_FAILED", CoverageGapCategory.REALTIME_START_FAILURE),
        ("INTERNAL_ERROR", CoverageGapCategory.REALTIME_START_FAILURE),
    ],
)
async def test_helper_fatal_message_opens_exact_coverage_gap(
    fatal_category: FatalCategory,
    gap_category: CoverageGapCategory,
) -> None:
    source = FakeSource(
        [
            FatalMessage(
                session_id=SESSION_ID,
                sequence=1,
                category=fatal_category,
                errno=None,
            )
        ]
    )
    store = FakeStore()
    snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
    snapshots.release.set()
    target = coordinator(source, store, snapshots)
    stop = asyncio.Event()
    running = asyncio.create_task(target.run(stop))
    while not store.opened_gaps:
        await asyncio.sleep(0)
    stop.set()
    await asyncio.wait_for(running, timeout=1)

    assert store.opened_gaps[0][0] is gap_category


@pytest.mark.asyncio
async def test_required_mode_fails_instead_of_silently_collecting() -> None:
    source = FakeSource([health(1), HelperProtocolError("bad frame")])
    store = FakeStore()
    snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
    snapshots.release.set()
    target = coordinator(source, store, snapshots, mode=RealtimeMode.REQUIRED)

    with pytest.raises(RealtimeRequiredError):
        await target.run(asyncio.Event())

    assert store.opened_gaps[0][0] is CoverageGapCategory.HELPER_PROTOCOL_ERROR


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "category"),
    [
        (PermissionError("denied"), CoverageGapCategory.REALTIME_PERMISSION_DENIED),
        (OSError("missing"), CoverageGapCategory.REALTIME_START_FAILURE),
        (ValueError("unsafe helper"), CoverageGapCategory.REALTIME_START_FAILURE),
    ],
)
async def test_helper_start_failure_falls_back_with_exact_category(
    error: Exception,
    category: CoverageGapCategory,
) -> None:
    async def failed_source():
        raise error

    store = FakeStore()
    snapshots = BlockingSnapshots(ProcessSnapshot(processes=(), complete=True))
    snapshots.release.set()
    target = ProcessTelemetryCoordinator(
        mode=RealtimeMode.AUTO,
        source_factory=failed_source,
        store=store,
        snapshot_provider=snapshots,
        external_device_id="device-123",
        clock_anchor=ANCHOR,
    )
    stop = asyncio.Event()
    running = asyncio.create_task(target.run(stop))
    while not store.opened_gaps:
        await asyncio.sleep(0)
    stop.set()
    await asyncio.wait_for(running, timeout=1)

    assert store.opened_gaps[0][0] is category


@pytest.mark.asyncio
async def test_healthy_snapshot_mismatch_opens_truthful_gap_without_process_start() -> None:
    source = FakeSource([health(1), health(2)])
    store = FakeStore()
    observed = PollingProcess(
        pid=77,
        create_time=1_700_000_000.0,
        ppid=1,
        name="missed",
        executable=None,
        user=None,
        command_line=(),
    )
    snapshots = SequenceSnapshots(
        [
            ProcessSnapshot(processes=(), complete=True),
            ProcessSnapshot(processes=(observed,), complete=True),
            ProcessSnapshot(processes=(observed,), complete=True),
        ]
    )
    target = coordinator(
        source,
        store,
        snapshots,
        reconciliation_heartbeats=1,
    )
    stop = asyncio.Event()
    running = asyncio.create_task(target.run(stop))
    while not store.opened_gaps:
        await asyncio.sleep(0)
    stop.set()
    await asyncio.wait_for(running, timeout=1)

    assert store.opened_gaps[0] == (
        CoverageGapCategory.REALTIME_RECONCILIATION_MISMATCH,
        None,
    )
    assert store.events == []


def test_restart_backoff_is_bounded_from_five_to_three_hundred_seconds() -> None:
    backoff = RestartBackoff(initial_seconds=5, maximum_seconds=300)

    assert [backoff.next_delay() for _ in range(8)] == [5, 10, 20, 40, 80, 160, 300, 300]
    backoff.reset()
    assert backoff.next_delay() == 5
