from dataclasses import replace
from pathlib import Path

import pytest
from test_process_collector import FakeProcess, iterator, process_info

from aegisx_agent.collectors.process import ProcessCollector
from aegisx_agent.command_line_observations import CommandLineObservationTracker
from aegisx_agent.events import normalize_observation
from aegisx_agent.outbox import Outbox
from aegisx_agent.realtime.reconciliation import PollingProcess, ProcessSnapshot


def process(pid: int = 42) -> PollingProcess:
    return PollingProcess(
        pid,
        1_700_000_000.0,
        1,
        "bash",
        "/usr/bin/bash",
        "student",
        ("bash", "-c", "sleep 1"),
        command_line_complete=True,
    )


def snapshot(*processes: PollingProcess, complete: bool = True) -> ProcessSnapshot:
    return ProcessSnapshot(processes, complete)


def test_observations_require_durable_ack_before_suppressing_unchanged_argv() -> None:
    tracker = CommandLineObservationTracker()
    first = tracker.observe(snapshot(process()))
    assert len(first) == 1
    assert first[0].event_type == "process.command_line_observed"
    assert first[0].source == "process_snapshot"
    assert first[0].data == {
        "pid": 42,
        "ppid": 1,
        "name": "bash",
        "executable": "/usr/bin/bash",
        "user": "student",
        "command_line": ["bash", "-c", "sleep 1"],
        "started_at": "2023-11-14T22:13:20+00:00",
        "command_line_complete": True,
    }
    assert tracker.observe(snapshot(process())) == first
    tracker.acknowledge(first)
    assert tracker.observe(snapshot(process())) == ()


def test_changed_argv_and_pid_reuse_emit_separate_observations() -> None:
    tracker = CommandLineObservationTracker()
    tracker.acknowledge(tracker.observe(snapshot(process())))
    changed = replace(process(), command_line=("bash", "-c", "sleep 2"))
    observed = tracker.observe(snapshot(changed))
    assert observed[0].data["command_line"] == ["bash", "-c", "sleep 2"]
    tracker.acknowledge(observed)
    reused = replace(changed, create_time=1_700_000_100.0)
    assert tracker.observe(snapshot(reused))[0].data["started_at"] == ("2023-11-14T22:15:00+00:00")


def test_incomplete_snapshot_keeps_prior_fingerprints_and_emits_valid_members() -> None:
    tracker = CommandLineObservationTracker()
    tracker.acknowledge(tracker.observe(snapshot(process())))
    assert tracker.observe(snapshot(complete=False)) == ()
    second = tracker.observe(snapshot(process(43), complete=False))
    assert [item.data["pid"] for item in second] == [43]
    tracker.acknowledge(second)
    assert tracker.observe(snapshot(process(), process(43))) == ()


def test_restart_persists_only_acknowledged_fingerprints_without_raw_argv(tmp_path: Path) -> None:
    path = tmp_path / "commands.json"
    tracker = CommandLineObservationTracker(state_path=path)
    pending = tracker.observe(snapshot(process()))
    assert not path.exists()
    assert len(CommandLineObservationTracker(state_path=path).observe(snapshot(process()))) == 1
    tracker.acknowledge(pending)
    assert "sleep" not in path.read_text()
    assert CommandLineObservationTracker(state_path=path).observe(snapshot(process())) == ()


def test_cache_permission_failure_preserves_journal_and_allows_next_cycle_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "commands.json"
    tracker = CommandLineObservationTracker(state_path=path)
    pending = tracker.observe(snapshot(process()))
    journal = Outbox(tmp_path / "outbox.sqlite3", max_events=100)
    try:
        event = normalize_observation(pending[0])
        journal.enqueue([event])

        def denied_replace(*args) -> None:
            raise PermissionError("test cache replacement denied")

        with monkeypatch.context() as patch:
            patch.setattr("aegisx_agent.command_line_observations.os.replace", denied_replace)
            tracker.acknowledge(pending)

        assert [item.id for item in journal.peek(10)] == [event.id]
        assert not path.exists()
        assert tracker.observe(snapshot(process())) == pending
        assert (
            CommandLineObservationTracker(state_path=path).observe(snapshot(process())) == pending
        )
        tracker.acknowledge(pending)
        assert tracker.observe(snapshot(process())) == ()
        assert CommandLineObservationTracker(state_path=path).observe(snapshot(process())) == ()
    finally:
        journal.close()


def test_fingerprint_cache_and_event_batch_are_bounded() -> None:
    tracker = CommandLineObservationTracker(max_entries=2, max_events=1)
    for pid in (41, 42, 43):
        tracker.acknowledge(tracker.observe(snapshot(process(pid))))
    assert tracker.observe(snapshot(process(43))) == ()
    assert len(tracker.observe(snapshot(process(41), process(42)))) == 1


def test_newest_command_observation_precedes_uncached_backlog_under_default_cap() -> None:
    tracker = CommandLineObservationTracker()
    older = tuple(replace(process(pid), create_time=1_600_000_000.0 + pid) for pid in range(1, 60))
    observed = tracker.observe(snapshot(*older, process(9999)))

    assert len(observed) == 40
    assert observed[0].data["pid"] == 9999
    assert observed[1].data["pid"] == 59
    assert observed[-1].data["pid"] == 21


def test_same_start_time_observations_use_stable_ascending_pid_order() -> None:
    tracker = CommandLineObservationTracker(max_events=1)

    assert tracker.observe(snapshot(process(43), process(42)))[0].data["pid"] == 42


@pytest.mark.parametrize(
    ("argv", "complete"),
    [
        (["bash", "-c", "true"], True),
        (["x" * 4097], False),
        (["x"] * 65, False),
        (None, False),
        (["x", 3], False),
        (["x" * 4096, ""], False),
    ],
)
def test_snapshot_preserves_raw_argv_completeness_before_bounding(argv, complete) -> None:
    info = process_info(42)
    info["cmdline"] = argv
    observed = ProcessCollector(process_iter=iterator([FakeProcess(info)])).snapshot()
    item = observed.processes[0]
    assert item.command_line_complete is complete
    assert len(item.command_line) <= 64
    assert sum(map(len, item.command_line)) <= 4096


def test_standard_cycle_emits_observation_on_baseline_and_retries_until_ack(tmp_path: Path) -> None:
    processes = [FakeProcess(process_info(42))]
    collector = ProcessCollector(
        process_iter=iterator(processes),
        state_path=tmp_path / "process-state.json",
        emit_command_line_observations=True,
    )
    first = collector.collect()
    assert [item.event_type for item in first] == ["process.command_line_observed"]
    assert [item.event_type for item in collector.collect()] == ["process.command_line_observed"]
    collector.acknowledge_command_line_observations()
    assert collector.collect() == []
    restarted = ProcessCollector(
        process_iter=iterator(processes),
        state_path=tmp_path / "process-state.json",
        emit_command_line_observations=True,
    )
    assert restarted.collect() == []


def test_standard_incomplete_cycle_emits_observation_without_start_or_exit() -> None:
    import psutil

    collector = ProcessCollector(
        process_iter=iterator(
            [
                FakeProcess(process_info(42)),
                FakeProcess(error=psutil.NoSuchProcess(43)),
            ]
        ),
        emit_command_line_observations=True,
    )
    assert [item.event_type for item in collector.collect()] == ["process.command_line_observed"]
