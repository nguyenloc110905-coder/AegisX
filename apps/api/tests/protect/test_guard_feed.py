"""Kernel exec-guard refusals reach the user; exited programs keep their call chain."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from aegisx_api.protect import daemon as daemon_mod
from aegisx_api.protect.config import ProtectConfig
from aegisx_api.protect.daemon import Guardian, Popups, read_events
from aegisx_api.protect.execstream import ExecEvent


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    return tmp_path


def _guardian(tmp_path: Path) -> Guardian:
    popups = Popups(enabled=False)
    shown: list[dict[str, object]] = []
    popups.show = lambda title, body, **kw: shown.append({"title": title, **kw}) or False  # type: ignore[method-assign]
    guardian = Guardian(ProtectConfig(watch_dirs=[], temp_dirs=[]).validate(), popups=popups,
                        verbose=False)
    guardian.guard_events = tmp_path / "events.jsonl"
    guardian.shown = shown  # type: ignore[attr-defined]
    return guardian


def _append(path: Path, **event: object) -> None:
    with open(path, "a") as handle:
        handle.write(json.dumps(event) + "\n")


def _poll(guardian: Guardian) -> int:
    guardian.guard_last_poll = 0.0
    return guardian.poll_guard()


def test_refusals_for_this_user_become_alerts(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path)
    me = os.geteuid()
    _append(guardian.guard_events, kind="exec_blocked", uid=me, reason="SHELL_SOCKET",
            filename="/bin/old", pid=1)
    assert _poll(guardian) == 0  # first look starts at the end: history is not news
    _append(guardian.guard_events, kind="exec_blocked", uid=me + 1, reason="MEMFD",
            filename="/x", pid=2)  # someone else's program: not ours to show
    _append(guardian.guard_events, kind="exec_blocked", uid=me, reason="SHELL_SOCKET",
            filename="/usr/bin/bash", comm="nc", pid=3)
    _append(guardian.guard_events, kind="exec_blocked", uid=me, reason="SHELL_SOCKET",
            filename="/usr/bin/bash", comm="nc", pid=4)  # same thing again: rate-limited
    assert _poll(guardian) == 1
    alert = guardian.shown[-1]  # type: ignore[attr-defined]
    assert "CHẶN" in str(alert["title"]) and alert["context"]["kind"] == "blocked"
    assert "không hề chạy" in str(alert["context"]["details"])
    assert [e["kind"] for e in read_events()][-1] == "exec_blocked"


def test_shell_from_pipe_observation_is_recorded_not_shown(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path)
    guardian.guard_events.write_text("")
    _poll(guardian)
    _append(guardian.guard_events, kind="exec_observed", uid=os.geteuid(), reason="SHELL_PIPE",
            filename="/usr/bin/sh", comm="bash", pid=7)
    _poll(guardian)
    assert guardian.shown == []  # type: ignore[attr-defined]
    assert read_events()[-1]["findings"][0]["rule"] == "CONTEXT_SHELL_FROM_PIPE"


def test_exited_program_keeps_its_call_chain(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path)
    now = time.monotonic()
    for pid, ppid, argv in ((990001, 1, ["bash", "-s"]),
                            (990002, 990001, ["bash", "-c", "exec -a x id"]),
                            (990003, 990002, ["[kworker/2:1-events]"])):
        guardian.handle_exec(ExecEvent(pid, ppid, os.geteuid(), "/usr/bin/id", tuple(argv),
                                       10**9, now))
    ctx = guardian.shown[-1]["context"]  # type: ignore[attr-defined]
    assert ctx["kind"] == "process-done"
    details = str(ctx["details"])
    assert "bash -c exec -a x id (pid 990002" in details and "bash -s (pid 990001" in details


def test_guard_dir_default() -> None:
    assert daemon_mod.GUARD_DIR == Path("/run/aegisx-guard")
