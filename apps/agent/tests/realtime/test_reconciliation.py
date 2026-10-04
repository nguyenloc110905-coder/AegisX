from uuid import UUID

from aegisx_agent.realtime.reconciliation import (
    PollingProcess,
    PollingReconciler,
    ProcessSnapshot,
    RealtimeSnapshotReconciler,
)
from aegisx_agent.realtime.types import KernelEventKind, KernelLifecycleRecord, ProcessIdentity


def process(pid: int, create_time: float = 1_700_000_000.0) -> PollingProcess:
    return PollingProcess(
        pid=pid,
        create_time=create_time,
        ppid=1,
        name="python",
        executable="/usr/bin/python3",
        user="student",
        command_line=("python3", "demo.py"),
    )


def snapshot(*items: PollingProcess, complete: bool = True) -> ProcessSnapshot:
    return ProcessSnapshot(processes=items, complete=complete)


def test_first_complete_snapshot_is_baseline_only_then_transitions_are_proved() -> None:
    reconciler = PollingReconciler()

    assert reconciler.observe(snapshot(process(42))) == ()
    assert reconciler.observe(snapshot(process(42))) == ()
    started = reconciler.observe(snapshot(process(42), process(43)))
    exited = reconciler.observe(snapshot(process(43)))
    repeated = reconciler.observe(snapshot(process(43)))

    assert [(item.event_type, item.data["pid"]) for item in started] == [("process.started", 43)]
    assert [(item.event_type, item.data["pid"]) for item in exited] == [("process.exited", 42)]
    assert repeated == ()


def test_incomplete_snapshot_never_updates_baseline_or_proves_exit() -> None:
    reconciler = PollingReconciler()
    reconciler.observe(snapshot(process(42)))

    assert reconciler.observe(snapshot(complete=False)) == ()
    assert reconciler.observe(snapshot(process(42))) == ()


def test_pid_reuse_produces_old_exit_and_new_start() -> None:
    reconciler = PollingReconciler()
    old = process(42, 1_700_000_000.0)
    replacement = process(42, 1_700_000_100.0)
    reconciler.observe(snapshot(old))

    events = reconciler.observe(snapshot(replacement))

    assert {event.event_type for event in events} == {"process.started", "process.exited"}
    assert next(event for event in events if event.event_type == "process.exited").data == {
        "pid": 42,
        "started_at": "2023-11-14T22:13:20+00:00",
    }
    assert (
        next(event for event in events if event.event_type == "process.started").data["started_at"]
        == "2023-11-14T22:15:00+00:00"
    )


def test_explicit_baseline_handoff_suppresses_snapshot_derived_transitions() -> None:
    reconciler = PollingReconciler()
    reconciler.observe(snapshot(process(42)))

    reconciler.establish_baseline(snapshot(process(42), process(99)))

    assert reconciler.observe(snapshot(process(42), process(99))) == ()
    assert [event.data["pid"] for event in reconciler.observe(snapshot(process(42)))] == [99]


def test_healthy_reconciliation_distinguishes_matched_start_from_unknown_process() -> None:
    tracker = RealtimeSnapshotReconciler()
    tracker.establish_baseline(snapshot(process(42)))
    tracker.note_record(
        KernelLifecycleRecord(
            kind=KernelEventKind.FORK,
            identity=ProcessIdentity(
                boot_id=UUID("11111111-2222-3333-4444-555555555555"),
                tgid=99,
                process_start_boottime_ns=1,
            ),
            event_boottime_ns=2,
            pid=99,
            parent_tgid=1,
            uid=1000,
            comm="matched",
        )
    )

    assert tracker.reconcile(snapshot(process(42), process(99))) == 0
    assert tracker.reconcile(snapshot(process(42), process(99), process(77))) == 1
    assert tracker.reconcile(snapshot(process(42), complete=False)) == 0
