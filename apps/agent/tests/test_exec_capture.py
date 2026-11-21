"""Exec-triggered immediate single-pid capture (closes the exec-transition race).

snapshot_pid() reads one process's argv the instant an exec event names it; feeding
that snapshot through the existing CommandLineObservationTracker yields the same
process.command_line_observed evidence the periodic poll would have produced — but
without waiting for the next poll.
"""

from __future__ import annotations

import subprocess
import time

from aegisx_agent.collectors.process import ProcessCollector
from aegisx_agent.command_line_observations import CommandLineObservationTracker


def test_snapshot_pid_captures_argv_of_a_live_process():
    proc = subprocess.Popen(["sleep", "2147483"])  # noqa: S607
    try:
        time.sleep(0.1)
        snap = ProcessCollector().snapshot_pid(proc.pid)
        assert snap.complete is True
        assert len(snap.processes) == 1
        captured = snap.processes[0]
        assert captured.pid == proc.pid
        assert "2147483" in captured.command_line
    finally:
        proc.kill()
        proc.wait()


def test_snapshot_pid_then_tracker_emits_command_line_observed():
    proc = subprocess.Popen(["sleep", "3141592"])  # noqa: S607
    try:
        time.sleep(0.1)
        snap = ProcessCollector().snapshot_pid(proc.pid)
        observations = CommandLineObservationTracker().observe(snap)
        assert len(observations) == 1
        obs = observations[0]
        assert obs.event_type == "process.command_line_observed"
        assert obs.source == "process_snapshot"
        assert obs.data["pid"] == proc.pid
        assert "3141592" in obs.data["command_line"]
        assert obs.data["command_line_complete"] is True
    finally:
        proc.kill()
        proc.wait()


def test_snapshot_pid_of_vanished_process_is_empty():
    snap = ProcessCollector().snapshot_pid(2_000_000_123)  # no such pid
    assert snap.processes == ()
    assert snap.complete is False
