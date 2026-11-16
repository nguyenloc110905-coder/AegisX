"""The `aegisx live` realtime feed builds valid events and reuses the real engine.

Metadata-only: no command here is executed and /proc is read only in the smoke test.
"""

from datetime import UTC, datetime

import pytest

from aegisx_api.detection.defaults import create_default_engine
from aegisx_api.operator import live

START = datetime(2026, 11, 14, 3, 0, 0, tzinfo=UTC)


def _rules(argv, executable=None):
    event = live.command_event(
        argv,
        executable or f"/usr/bin/{argv[0]}",
        pid=4321,
        ppid=1,
        uid=1000,
        started_at=START,
    )
    return {r.rule_id for r in create_default_engine().evaluate(event)}


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["setenforce", "0"], "SELINUX_ENFORCE_DISABLE_V1"),
        (["useradd", "-o", "-u", "0", "x"], "ROOT_USER_ADD_V1"),
        (["ufw", "disable"], "FIREWALL_DISABLE_V1"),
        (["chattr", "+i", "/usr/local/bin/x"], "FILE_IMMUTABLE_SET_V1"),
    ],
)
def test_live_event_triggers_expected_rule(argv, expected):
    assert expected in _rules(argv)


@pytest.mark.parametrize("argv", [["setenforce", "1"], ["useradd", "-m", "alice"], ["true"]])
def test_live_event_benign_is_clean(argv):
    assert _rules(argv) == set()


def test_demo_rows_split_into_detections_and_benign():
    engine = create_default_engine()
    for _label, event, is_benign in live._demo_events():
        results = engine.evaluate(event)
        assert (results == []) is is_benign


def test_run_live_demo_returns_zero(capsys):
    assert live.run_live(interval=0.25, show_clean=False, once=True, demo=True) == 0
    out = capsys.readouterr().out
    assert "SELINUX_ENFORCE_DISABLE_V1" in out
    assert "Incident" in out


def test_run_live_once_scans_proc_without_error(capsys):
    # Smoke test: a single /proc baseline scan on this Linux host returns cleanly.
    assert live.run_live(interval=0.25, show_clean=False, once=True, demo=False) == 0
    assert "baseline:" in capsys.readouterr().out
