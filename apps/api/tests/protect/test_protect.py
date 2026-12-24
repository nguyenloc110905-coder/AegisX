"""AegisX Protect: config, quarantine, inotify, process inspection, daemon actions."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegisx_api.detection.defaults import create_default_engine
from aegisx_api.protect import cli as protect_cli
from aegisx_api.protect.config import ProtectConfig, load_config, render_template
from aegisx_api.protect.daemon import (
    EventLog,
    FrozenStore,
    Guardian,
    PopupAnswer,
    Popups,
    read_events,
    thaw_process,
)
from aegisx_api.protect.inotify import InotifyWatcher
from aegisx_api.protect.procscan import (
    CodeScanCache,
    ProcessInspector,
    ProcInfo,
    _script_path,
    read_proc,
    trait_findings,
)
from aegisx_api.protect.quarantine import Quarantine, TrustList, sha256_file

REVERSE_SHELL = "bash -i >& /dev/tcp/127.0.0.1/9 0>&1"
PNG = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00"
       b"\x00\x1f\x15\xc4\x89\x00\x00\x00\x00IEND\xaeB`\x82")


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    return tmp_path


class SilentPopups(Popups):
    def __init__(self) -> None:
        super().__init__(enabled=False)
        self.shown: list[tuple[str, str, dict[str, str] | None, dict[str, object] | None]] = []

    def show(self, title, body, *, urgency="critical", actions=None, context=None):  # type: ignore[no-untyped-def,override]
        self.shown.append((title, body, actions, context))
        return False


def _guardian(tmp_path: Path, **overrides: object) -> Guardian:
    config = ProtectConfig(watch_dirs=[str(tmp_path / "dl")], temp_dirs=[], **overrides)  # type: ignore[arg-type]
    (tmp_path / "dl").mkdir(exist_ok=True)
    return Guardian(config.validate(), popups=SilentPopups(), verbose=False)


# ---------------- config ----------------
def test_config_defaults_and_overrides(tmp_path: Path) -> None:
    path = tmp_path / "protect.toml"
    path.write_text('mode = "freeze"\nnotify_threshold = 70\nwatch_dirs = ["~/x"]\n'
                    'unknown = 1\nprocess_interval = 0.01\n')
    config = load_config(path)
    assert config.mode == "freeze"
    assert config.notify_threshold == 70
    assert config.watch_dirs == [str(Path.home() / "x")]
    assert config.process_interval == 0.2  # clamped


def test_config_rejects_bad_values_and_never_freezes_below_critical(tmp_path: Path) -> None:
    path = tmp_path / "protect.toml"
    path.write_text('mode = "kill-everything"\nfreeze_threshold = 10\nnotify_threshold = 500\n'
                    'download_action = "delete"\n')
    config = load_config(path)
    assert config.mode == "freeze"  # unknown mode → the default, never "kill-everything"
    assert config.freeze_threshold == 80
    assert config.notify_threshold == 60
    assert config.download_action == "quarantine"


def test_config_broken_toml_falls_back(tmp_path: Path) -> None:
    path = tmp_path / "protect.toml"
    path.write_text("mode = = =")
    assert load_config(path).mode == "freeze"  # defaults, protection stays on


def test_template_round_trips(tmp_path: Path) -> None:
    config = ProtectConfig(mode="freeze", watch_dirs=["/a b"], temp_dirs=[]).validate()
    path = tmp_path / "p.toml"
    path.write_text(render_template(config))
    again = load_config(path)
    assert again.mode == "freeze" and again.watch_dirs == ["/a b"] and again.temp_dirs == []


# ---------------- quarantine / trust ----------------
def test_quarantine_add_restore_delete(tmp_path: Path) -> None:
    src = tmp_path / "evil.sh"
    src.write_text("#!/bin/sh\necho hi\n")
    src.chmod(0o755)
    q = Quarantine(tmp_path / "q")
    entry = q.add(str(src), sha256=sha256_file(src), score=90, severity="critical",
                  rules=["X", "X", "A"])
    assert not src.exists()
    assert entry.rules == ["A", "X"]
    assert stat.S_IMODE(q.payload(entry).stat().st_mode) == 0o400  # not executable
    assert [e.id for e in q.entries()] == [entry.id]
    restored = q.restore(entry.id)
    assert restored == src and src.read_text().startswith("#!/bin/sh")
    assert stat.S_IMODE(src.stat().st_mode) == 0o755
    assert q.entries() == []
    entry = q.add(str(src), sha256="0" * 64, score=90, severity="critical", rules=[])
    q.delete(entry.id)
    assert q.entries() == []
    with pytest.raises(KeyError):
        q.get(entry.id)
    with pytest.raises(ValueError):
        q.get("../etc")


def test_restore_never_overwrites(tmp_path: Path) -> None:
    src = tmp_path / "f.txt"
    src.write_text("one")
    q = Quarantine(tmp_path / "q")
    entry = q.add(str(src), sha256="0" * 64, score=90, severity="critical", rules=[])
    src.write_text("new file with same name")
    restored = q.restore(entry.id)
    assert restored.name == "f.txt.restored" and src.read_text() == "new file with same name"


def test_trust_list(tmp_path: Path) -> None:
    trust = TrustList(tmp_path / "t.txt")
    assert "ab" * 32 not in trust
    trust.add("AB" * 32, "note")
    assert "ab" * 32 in TrustList(tmp_path / "t.txt")


# ---------------- inotify ----------------
def test_inotify_reports_written_and_moved_files_and_new_dirs(tmp_path: Path) -> None:
    root = tmp_path / "w"
    root.mkdir()
    watcher = InotifyWatcher()
    try:
        assert watcher.add_tree(str(root), 2) == 1
        (root / "a.txt").write_text("x")
        (tmp_path / "b.part").write_text("y")
        os.rename(tmp_path / "b.part", root / "b.bin")
        (root / "sub").mkdir()
        time.sleep(0.05)
        got = list(watcher.read())
        (root / "sub" / "c.txt").write_text("z")
        time.sleep(0.05)
        got += list(watcher.read())
    finally:
        watcher.close()
    assert str(root / "a.txt") in got
    assert str(root / "b.bin") in got
    assert str(root / "sub" / "c.txt") in got


# ---------------- process inspection ----------------
def _info(exe: str, argv: list[str], cwd: str = "/") -> ProcInfo:
    return ProcInfo(pid=4242, ppid=1, uid=1000, start_ticks=1, exe_raw=exe, argv=argv, cwd=cwd)


@pytest.mark.parametrize(("exe", "argv", "rule"), [
    ("/memfd:payload (deleted)", ["x"], "PROC_FILELESS_MEMFD"),
    ("/dev/shm/.x", ["./x"], "PROC_EXEC_FROM_SHM"),  # noqa: S108 - /proc path fixture
    ("/tmp/miner", ["/tmp/miner"], "PROC_EXEC_FROM_TEMP"),  # noqa: S108 - /proc path fixture
    ("/home/u/.x/agent (deleted)", ["agent"], "PROC_EXE_DELETED"),
    ("/home/u/bin/x", ["[kworker/0:1]"], "PROC_KTHREAD_MASQUERADE"),
])
def test_trait_findings(exe: str, argv: list[str], rule: str) -> None:
    found = {f.rule_id: f for f in trait_findings(_info(exe, argv))}
    assert rule in found and found[rule].score >= 70


def test_benign_traits_stay_quiet() -> None:
    assert trait_findings(_info("/usr/bin/bash", ["bash"])) == []
    assert trait_findings(_info("/memfd:runc_cloned:/proc/self/exe (deleted)", ["runc"])) == []
    deleted_system = trait_findings(_info("/usr/lib/firefox/firefox (deleted)", ["firefox"]))
    assert all(f.score < 60 for f in deleted_system)  # upgrade leftovers: context only


def test_script_path_resolution() -> None:
    assert _script_path(_info("/usr/bin/bash", ["bash", "run.sh"], cwd="/w")) == "/w/run.sh"
    assert _script_path(_info("/usr/bin/python3.12", ["python3.12", "-u", "/x/a.py"])) == "/x/a.py"
    assert _script_path(_info("/usr/bin/bash", ["bash", "-c", "ls"])) is None
    assert _script_path(_info("/usr/bin/ls", ["ls", "a"])) is None


def test_inspector_scores_behavior_and_code(tmp_path: Path) -> None:
    inspector = ProcessInspector(create_default_engine())
    verdict = inspector.inspect(_info("/usr/bin/bash", ["bash", "-c", REVERSE_SHELL]))
    assert verdict.score >= 90 and verdict.runtime_score >= 90
    script = tmp_path / "s.sh"
    script.write_text(f"#!/bin/bash\n{REVERSE_SHELL}\n")
    verdict = inspector.inspect(_info("/usr/bin/bash", ["bash", str(script)]))
    assert verdict.score >= 90
    # Static content alone never auto-freezes (a /tmp script adds only weak context).
    assert verdict.runtime_score < 90
    assert {f.rule_id for f in verdict.findings if f.score >= 90} == {"CODE:BASH_SOCKET_SHELL_V1"}


def test_code_cache_ignores_container_rules_for_elf(tmp_path: Path) -> None:
    elf = tmp_path / "prog"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 64 + b"PK\x03\x04" + b"\x00" * 64)
    cache = CodeScanCache(create_default_engine())
    assert cache.findings(str(elf), "executable") == []
    assert cache.findings(str(elf), "executable") == [] and cache.scanned == 1  # cached


def test_live_sweep_of_this_machine_has_no_critical_false_positive() -> None:
    verdicts = ProcessInspector(create_default_engine()).sweep()
    assert [v for v in verdicts if v.runtime_score >= 90] == []


# ---------------- daemon: files ----------------
def test_dangerous_download_is_quarantined_safe_is_left(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path)
    safe = tmp_path / "dl" / "note.txt"
    safe.write_text("buy milk")
    evil = tmp_path / "dl" / "wall.png"
    evil.write_bytes(PNG + f"\n{REVERSE_SHELL}\n".encode())
    guardian.handle_file(str(safe))
    report = guardian.handle_file(str(evil))
    assert report is not None and report.score >= 80
    assert safe.exists() and not evil.exists()
    entries = guardian.quarantine.entries()
    assert len(entries) == 1 and entries[0].original_path == str(evil)
    kinds = [e["kind"] for e in read_events()]
    assert kinds == ["file_quarantined"]
    title, _body, actions, context = guardian.popups.shown[-1]  # type: ignore[attr-defined]
    assert "tạm giữ" in title and actions and {"keep", "delete", "details"} <= set(actions)
    # The user keeps it from the popup: file returns and is trusted from now on.
    guardian.handle_answer(PopupAnswer("keep", context or {}))
    assert evil.exists()
    guardian.file_cache.clear()
    guardian.handle_file(str(evil))
    assert evil.exists()


def test_notify_only_and_medium_files_are_not_moved(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path, download_action="notify")
    evil = tmp_path / "dl" / "x.sh"
    evil.write_text(f"#!/bin/sh\n{REVERSE_SHELL}\n")
    guardian.handle_file(str(evil))
    assert evil.exists() and guardian.counts["files_flagged"] == 1
    _t, _b, actions, context = guardian.popups.shown[-1]  # type: ignore[attr-defined]
    assert actions and "quarantine" in actions
    guardian.handle_answer(PopupAnswer("quarantine", context or {}))
    assert not evil.exists()


def test_partial_and_hidden_downloads_are_skipped(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path)
    for name in ("a.part", "b.crdownload", ".hidden"):
        path = tmp_path / "dl" / name
        path.write_text(REVERSE_SHELL)
        assert guardian.handle_file(str(path)) is None


# ---------------- daemon: processes / freeze ----------------
def _spawn_reverse_shell_shape() -> subprocess.Popen[bytes]:
    # Connects to a closed loopback port (refused) — nothing reaches any host.
    return subprocess.Popen(  # noqa: S603
        ["/bin/bash", "-c", f"{REVERSE_SHELL} & sleep 30 & wait"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,  # no controlling tty: `bash -i` must not stop on SIGTTIN
    )


def _state(pid: int, want: tuple[str, ...] = (), timeout: float = 3.0) -> str:
    """Process state; with ``want``, poll until it is reached (signals land async)."""
    deadline = time.monotonic() + timeout
    while True:
        with open(f"/proc/{pid}/stat") as handle:
            state = handle.read().rpartition(")")[2].split()[0]
        if not want or state in want or time.monotonic() > deadline:
            return state
        time.sleep(0.02)


def test_freeze_mode_freezes_then_user_releases(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path, mode="freeze")
    proc = _spawn_reverse_shell_shape()
    try:
        time.sleep(0.2)
        info = read_proc(proc.pid)
        assert info is not None
        guardian.handle_process(guardian.inspector.inspect(info), origin="test")
        assert _state(proc.pid, ("T",)) == "T"
        assert proc.pid in FrozenStore().live()
        _t, _b, actions, context = guardian.popups.shown[-1]  # type: ignore[attr-defined]
        assert actions and {"kill", "release", "details"} <= set(actions)
        assert "freeze" not in actions  # already paused
        guardian.handle_answer(PopupAnswer("release", context or {}))
        assert _state(proc.pid, ("S", "R")) in ("S", "R")
        assert FrozenStore().live() == {}
    finally:
        proc.kill()
        proc.wait()


def test_monitor_mode_never_freezes_and_dedups(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path, mode="monitor")
    proc = _spawn_reverse_shell_shape()
    try:
        time.sleep(0.2)
        info = read_proc(proc.pid)
        assert info is not None
        verdict = guardian.inspector.inspect(info)
        guardian.handle_process(verdict, origin="test")
        guardian.handle_process(verdict, origin="test")
        assert _state(proc.pid) in ("S", "R")
        assert guardian.counts["processes_flagged"] == 1
        _t, _b, actions, context = guardian.popups.shown[-1]  # type: ignore[attr-defined]
        assert actions and "freeze" in actions
        guardian.handle_answer(PopupAnswer("freeze", context or {}))  # user asks to freeze
        assert _state(proc.pid, ("T",)) == "T"
        assert thaw_process(proc.pid, kill=True) == "killed"
    finally:
        proc.kill()
        proc.wait()


def test_second_stop_signal_interrupts_a_stuck_step(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path)
    guardian.stop()  # first: graceful, finish the current step
    assert guardian._stop
    with pytest.raises(KeyboardInterrupt):  # second: interrupt whatever is running
        guardian.stop()


def test_thaw_refuses_processes_aegisx_did_not_freeze() -> None:
    assert thaw_process(os.getpid()) == "not-frozen-by-aegisx"


def test_guardian_run_loop_end_to_end(tmp_path: Path) -> None:
    guardian = _guardian(tmp_path, mode="freeze", initial_scan_hours=0.0, process_interval=0.2)
    import threading

    def drop() -> None:
        time.sleep(1.0)
        (tmp_path / "dl" / "evil.png").write_bytes(PNG + REVERSE_SHELL.encode())

    threading.Thread(target=drop, daemon=True).start()
    assert guardian.run(max_seconds=3.0) == 0
    assert not (tmp_path / "dl" / "evil.png").exists()
    kinds = [e["kind"] for e in read_events()]
    assert kinds[0] == "started" and "file_quarantined" in kinds and kinds[-1] == "stopped"


# ---------------- popups ----------------
def test_popup_button_answer_reaches_queue(tmp_path: Path) -> None:
    fake = tmp_path / "notify-send"
    fake.write_text("#!/bin/sh\necho 7\necho release\n")  # -p: id first, then the button
    fake.chmod(0o755)
    popups = Popups(enabled=False)
    popups.notify_send = str(fake)
    shown: list[int] = []
    popups.on_shown = lambda nid, ctx: shown.append(nid)
    assert popups.show("t", "b", actions={"release": "Thả"}, context={"pid": 1})
    answer = popups.answers.get(timeout=5)
    assert answer.action == "release" and answer.context == {"pid": 1}
    assert shown == [7] and popups.open == {}


def test_unanswered_popups_are_withdrawn_when_the_daemon_stops(tmp_path: Path) -> None:
    fake = tmp_path / "notify-send"
    marker = tmp_path / "withdrawn"
    fake.write_text(f"#!/bin/sh\ntrap 'touch {marker}; exit 0' INT\necho 9\n"
                    "while :; do sleep 0.05; done\n")
    fake.chmod(0o755)
    popups = Popups(enabled=False)
    popups.notify_send = str(fake)
    popups.show("t", "b", actions={"kill": "Kết thúc"})
    deadline = time.monotonic() + 5
    while not popups.open and time.monotonic() < deadline:
        time.sleep(0.02)
    assert list(popups.open) == [9]
    assert popups.close_all() == 1
    assert marker.exists() and popups.answers.empty()


# ---------------- CLI ----------------
def test_cli_commands_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    EventLog().write("file_flagged", path="/x", score=75, severity="high", rules=["R"])
    assert protect_cli.main(["alerts"]) == 0
    assert "file flagged" in capsys.readouterr().out
    assert protect_cli.main(["quarantine", "list"]) == 0
    assert protect_cli.main(["frozen"]) == 0
    assert protect_cli.main(["protect-config", "--write"]) == 0
    assert protect_cli.main(["protect-config", "--write"]) == 1  # no silent overwrite
    target = tmp_path / "f"
    target.write_text("x")
    assert protect_cli.main(["trust", str(target)]) == 0
    assert sha256_file(target) in TrustList()
    assert protect_cli.main(["scan-downloads", str(tmp_path / "nothing-here")]) == 0


def test_cli_scan_downloads_quarantines(tmp_path: Path) -> None:
    folder = tmp_path / "Downloads"
    folder.mkdir()
    (folder / "x.png").write_bytes(PNG + REVERSE_SHELL.encode())
    assert protect_cli.main(["scan-downloads", str(folder), "--quarantine"]) == 4
    assert not (folder / "x.png").exists() and len(Quarantine().entries()) == 1


def test_operator_cli_routes_protect_commands() -> None:
    from aegisx_api.operator.cli import _protect_argv

    assert _protect_argv(["--env-file", ".env", "protect-status"]) == ["protect-status"]
    assert _protect_argv(["thaw", "12"]) == ["thaw", "12"]
    assert _protect_argv(["--env-file", ".env", "status"]) is None


def test_service_unit_points_at_this_checkout() -> None:
    unit = protect_cli._unit_text()
    assert "aegisx_api.protect.cli protect\n" in unit and "--mode" not in unit
    assert sys.platform.startswith("linux")
    assert "/apps/api/.venv/bin/python" in unit
