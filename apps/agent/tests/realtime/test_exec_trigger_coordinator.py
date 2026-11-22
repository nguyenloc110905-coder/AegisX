"""Exec-triggered immediate capture wired into the coordinator.

When the eBPF source reports an EXEC lifecycle record, the coordinator reads
/proc for that pid at once (via the opt-in pid_snapshot_provider) and journals
the resulting process.command_line_observed evidence through the same tracker
the periodic path uses — closing the exec-transition race without waiting for
the next poll. These tests exercise that branch with a fake provider; no eBPF.
"""

import pytest

from aegisx_agent.realtime.coordinator import ProcessTelemetryCoordinator, RealtimeMode
from aegisx_agent.realtime.reconciliation import PollingProcess, ProcessSnapshot
from aegisx_agent.realtime.types import KernelEventKind, KernelLifecycleRecord, ProcessIdentity

from .fakes import BOOT_ID, FakeSource, FakeStore, source_factory
from .test_coordinator import ANCHOR


def _coordinator(store: FakeStore, provider) -> ProcessTelemetryCoordinator:
    async def snapshots() -> ProcessSnapshot:
        return ProcessSnapshot((), complete=True)

    return ProcessTelemetryCoordinator(
        mode=RealtimeMode.AUTO,
        source_factory=source_factory(FakeSource([])),
        store=store,
        snapshot_provider=snapshots,
        pid_snapshot_provider=provider,
        external_device_id="device-123",
        clock_anchor=ANCHOR,
    )


def _record(kind: KernelEventKind, tgid: int) -> KernelLifecycleRecord:
    return KernelLifecycleRecord(
        kind=kind,
        identity=ProcessIdentity(boot_id=BOOT_ID, tgid=tgid, process_start_boottime_ns=1),
        event_boottime_ns=2,
        pid=tgid,
        parent_tgid=1,
        uid=1000,
        comm="bash",
        executable="/usr/bin/bash",
    )


def _snapshot_of(tgid: int) -> ProcessSnapshot:
    return ProcessSnapshot(
        (
            PollingProcess(
                tgid,
                1_700_000_000.0,
                1,
                "bash",
                "/usr/bin/bash",
                "student",
                ("bash", "-i"),
                command_line_complete=True,
            ),
        ),
        complete=True,
    )


@pytest.mark.asyncio
async def test_exec_record_triggers_immediate_argv_capture() -> None:
    captured: list[int] = []

    async def provider(pid: int) -> ProcessSnapshot:
        captured.append(pid)
        return _snapshot_of(pid)

    store = FakeStore()
    target = _coordinator(store, provider)
    await target._exec_triggered_capture(_record(KernelEventKind.EXEC, 4242))

    assert captured == [4242]
    assert len(store.events) == 1
    assert store.events[0].event_type == "process.command_line_observed"
    assert store.events[0].source == "process_snapshot"
    assert store.events[0].data["pid"] == 4242


@pytest.mark.asyncio
async def test_fork_and_exit_records_do_not_trigger_capture() -> None:
    called: list[int] = []

    async def provider(pid: int) -> ProcessSnapshot:
        called.append(pid)
        return _snapshot_of(pid)

    store = FakeStore()
    target = _coordinator(store, provider)
    await target._exec_triggered_capture(_record(KernelEventKind.FORK, 1))
    await target._exec_triggered_capture(_record(KernelEventKind.EXIT, 2))

    assert called == []
    assert store.events == []


@pytest.mark.asyncio
async def test_disabled_provider_is_a_no_op() -> None:
    store = FakeStore()
    target = _coordinator(store, None)  # provider off (default)
    await target._exec_triggered_capture(_record(KernelEventKind.EXEC, 7))
    assert store.events == []


@pytest.mark.asyncio
async def test_capture_error_is_swallowed_and_does_not_break_the_flow() -> None:
    async def provider(pid: int) -> ProcessSnapshot:
        raise RuntimeError("boom: /proc read failed")

    store = FakeStore()
    target = _coordinator(store, provider)
    # Must not raise — the lifecycle record is already durable.
    await target._exec_triggered_capture(_record(KernelEventKind.EXEC, 99))
    assert store.events == []
