"""eBPF exec stream: protocol client, short-lived pipelines, context signals."""
# ruff: noqa: S108 - /tmp and /dev/shm paths here are fixtures being *recognized*, not used

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from aegisx_api.protect.config import ProtectConfig
from aegisx_api.protect.daemon import Guardian, Popups, read_events
from aegisx_api.protect.execstream import ExecEvent, ExecStream
from aegisx_api.protect.procscan import ProcInfo, context_findings, is_bare_shell, pipe_feeder


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    return tmp_path


FAKE_HELPER = r'''#!{python}
import json, os, socket, struct, time, uuid
sock = socket.socket(fileno=int(os.environ["AEGISX_HELPER_FD"]))
H = struct.Struct(">4sHHI")
session, boot = str(uuid.uuid4()), str(uuid.uuid4())
def send(kind, payload):
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    sock.send(H.pack(b"AGXR", 1, kind, len(body)) + body)
send(1, {{"helper_version": "test", "boot_id": boot, "session_id": session,
          "supported_hooks": ["sched_process_fork", "sched_process_exec", "sched_process_exit"]}})
for seq, argv in enumerate([["base64", "-d"], ["sh"]], start=1):
    send(3, {{"session_id": session, "sequence": seq, "boot_id": boot, "pid": 900 + seq,
              "tgid": 900 + seq, "parent_tgid": 900, "uid": 1000, "comm": argv[0],
              "process_start_boottime_ns": 1000, "event_boottime_ns": 2000,
              "executable": "/usr/bin/" + argv[0], "command_line": argv}})
sock.settimeout(5)
ack = sock.recv(1024)
open(os.environ.get("ACK_FILE", "/dev/null"), "wb").write(ack)
time.sleep(2)
'''


def test_exec_stream_speaks_the_helper_protocol(tmp_path: Path) -> None:
    helper = tmp_path / "fake-helper"
    helper.write_text(FAKE_HELPER.format(python=sys.executable))
    helper.chmod(0o755)
    stream = ExecStream(helper)
    assert stream.start(), stream.error
    try:
        events = [stream.events.get(timeout=5) for _ in range(2)]
    finally:
        stream.close()
    assert [e.argv for e in events] == [("base64", "-d"), ("sh",)]
    assert {e.ppid for e in events} == {900} and events[0].pid == 901


def test_missing_helper_falls_back_cleanly(tmp_path: Path) -> None:
    stream = ExecStream(tmp_path / "no-such-helper")
    assert not stream.start() and stream.error


# ---- pipelines seen from outside ----
def _guardian() -> Guardian:
    popups = Popups(enabled=False)
    shown: list[dict[str, object]] = []
    popups.show = lambda title, body, **kw: shown.append({"title": title, **kw}) or False  # type: ignore[method-assign]
    guardian = Guardian(ProtectConfig(watch_dirs=[], temp_dirs=[]).validate(), popups=popups,
                        verbose=False)
    guardian.shown = shown  # type: ignore[attr-defined]
    return guardian


def _event(pid: int, argv: list[str], ppid: int = 4242) -> ExecEvent:
    return ExecEvent(pid=pid, ppid=ppid, uid=1000, executable="/usr/bin/" + argv[0],
                     argv=tuple(argv), start_boottime_ns=10**9, event_monotonic=time.monotonic())


@pytest.mark.parametrize("order", ["feeder-first", "shell-first"])
@pytest.mark.parametrize(("feeder", "rule"), [
    (["base64", "-d"], "PIPE_DECODE_TO_SHELL"),
    (["curl", "-fsSL", "http://example.invalid/x"], "PIPE_DOWNLOAD_TO_SHELL"),
])
def test_decode_or_download_piped_into_a_shell(order: str, feeder: list[str], rule: str) -> None:
    guardian = _guardian()
    events = [_event(999901, feeder), _event(999902, ["sh"])]
    for event in events if order == "feeder-first" else events[::-1]:
        guardian.handle_exec(event)
    alerts = guardian.shown  # type: ignore[attr-defined]
    assert len(alerts) == 1
    ctx = alerts[0]["context"]
    assert ctx["kind"] == "process-done" and rule in ctx["rules"]  # it already finished
    assert "đã chạy xong" in str(ctx["details"])
    assert not {"freeze", "kill"} & set(alerts[0]["actions"])  # nothing left to stop


def test_no_pipeline_for_encoding_or_unrelated_processes() -> None:
    guardian = _guardian()
    guardian.handle_exec(_event(999911, ["base64"]))  # encoding, not decoding
    guardian.handle_exec(_event(999912, ["sh"]))
    guardian.handle_exec(_event(999913, ["base64", "-d"], ppid=1111))
    guardian.handle_exec(_event(999914, ["sh"], ppid=2222))  # different parent
    assert guardian.shown == []  # type: ignore[attr-defined]


def test_bare_shell_and_feeder_shapes() -> None:
    assert is_bare_shell(["sh"]) and is_bare_shell(["/bin/bash", "-s"])
    assert not is_bare_shell(["sh", "script.sh"]) and not is_bare_shell(["bash", "-c", "x"])
    assert pipe_feeder(["base64", "--decode"]) and pipe_feeder(["xxd", "-r", "-p"])
    assert pipe_feeder(["base64", "file"]) is None and pipe_feeder(["ls"]) is None


# ---- context signals: recorded, never a popup ----
def _info(argv: list[str], cwd: str = "/") -> ProcInfo:
    return ProcInfo(1, 1, 1000, 1, "/usr/bin/" + argv[0], argv, cwd)


@pytest.mark.parametrize(("argv", "rule"), [
    (["touch", "-t", "202001010000", "/tmp/x"], "CONTEXT_TIMESTOMP"),
    (["touch", "-r", "/etc/passwd", "/tmp/x"], "CONTEXT_TIMESTOMP"),
    (["find", "/", "-perm", "-4000"], "CONTEXT_SUID_SEARCH"),
    (["find", "/usr", "-perm", "-u=s", "-type", "f"], "CONTEXT_SUID_SEARCH"),
    (["sh", "/dev/shm/x.sh"], "PROC_SCRIPT_FROM_SHM"),
])
def test_context_signals(argv: list[str], rule: str) -> None:
    assert rule in {f.rule_id for f in context_findings(_info(argv))}


@pytest.mark.parametrize("argv", [
    ["touch", "notes.txt"], ["find", ".", "-name", "*.py"], ["find", "/", "-perm", "644"],
    ["bash", "/home/u/run.sh"],
])
def test_ordinary_commands_have_no_context_signal(argv: list[str]) -> None:
    assert context_findings(_info(argv)) == []


def test_context_only_is_recorded_without_a_popup() -> None:
    guardian = _guardian()
    guardian.handle_exec(_event(999921, ["touch", "-t", "202001010000", "/tmp/a"]))
    guardian.handle_exec(_event(999922, ["touch", "-t", "202001010000", "/tmp/a"]))
    assert guardian.shown == []  # type: ignore[attr-defined]
    noted = [e for e in read_events() if e["kind"] == "process_noted"]
    assert len(noted) == 1 and noted[0]["findings"][0]["rule"] == "CONTEXT_TIMESTOMP"
