from __future__ import annotations

import json
import signal
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from aegisx_api.detection.types import DetectionResult
from aegisx_api.operator import respond
from aegisx_api.operator.respond import Responder


def result(score: int, severity: str = "critical") -> DetectionResult:
    return DetectionResult(device_id=uuid4(), source_event_id=uuid4(), rule_id="R",
        timestamp=datetime.now(UTC), severity=severity,  # type: ignore[arg-type]
        score_contribution=score, reason="t", evidence_event_ids=())


class FakeSig:
    def __init__(self) -> None:
        self.calls: list[tuple[int, int]] = []

    def __call__(self, pid: int, sig: int) -> None:
        self.calls.append((pid, sig))


@pytest.fixture
def names(monkeypatch):
    table = {5000: "bash", 5001: "python3", 5002: "sshd"}
    monkeypatch.setattr(respond, "_proc_name", lambda pid: table.get(pid, "x"))
    monkeypatch.setattr(respond, "_ancestry", lambda pid: {pid})
    return table


def mk(tmp_path, arm, sig):
    return Responder(arm=arm, log_path=tmp_path / "r.log", signaller=sig, self_pid=99999)


def test_below_threshold_is_ignored(tmp_path, names):
    sig = FakeSig()
    r = mk(tmp_path, True, sig)
    assert r.consider(5000, "cmd", [result(80)]) is None
    assert sig.calls == []


def test_dry_run_would_freeze_but_does_not_signal(tmp_path, names):
    sig = FakeSig()
    r = mk(tmp_path, False, sig)
    assert r.consider(5000, "bash -i >& /dev/tcp/…", [result(90)]) == "would-freeze"
    assert sig.calls == []
    assert r.would_freeze == 1 and r.froze == 0


def test_armed_freezes_unprotected_process(tmp_path, names):
    sig = FakeSig()
    r = mk(tmp_path, True, sig)
    assert r.consider(5000, "cmd", [result(95)]) == "frozen"
    assert sig.calls == [(5000, signal.SIGSTOP)]
    assert 5000 in r.frozen and r.froze == 1


def test_protected_by_name_is_never_frozen(tmp_path, names):
    sig = FakeSig()
    r = mk(tmp_path, True, sig)
    assert r.consider(5002, "sshd", [result(99)]) == "protected"  # sshd
    assert sig.calls == []


def test_protected_pid_one_and_self(tmp_path, names):
    r = mk(tmp_path, True, FakeSig())
    assert r.is_protected(1) is True
    assert r.is_protected(99999) is True  # self_pid ancestry


def test_thaw_resumes_and_forgets(tmp_path, names):
    sig = FakeSig()
    r = mk(tmp_path, True, sig)
    r.consider(5000, "cmd", [result(95)])
    assert r.thaw(5000) is True
    assert sig.calls[-1] == (5000, signal.SIGCONT)
    assert 5000 not in r.frozen


def test_thaw_all(tmp_path, names):
    sig = FakeSig()
    r = mk(tmp_path, True, sig)
    r.consider(5000, "a", [result(95)])
    r.consider(5001, "b", [result(95)])
    assert r.thaw_all() == 2
    assert r.frozen == {}


def test_audit_log_written(tmp_path, names):
    r = mk(tmp_path, False, FakeSig())
    r.consider(5000, "bad", [result(90)])
    line = json.loads((tmp_path / "r.log").read_text().strip().splitlines()[-1])
    assert line["action"] == "would-freeze" and line["pid"] == 5000 and line["armed"] is False


def test_kernel_thread_without_exe_is_protected(tmp_path, monkeypatch):
    monkeypatch.setattr(respond, "_proc_name", lambda pid: "")  # unreadable exe
    monkeypatch.setattr(respond, "_ancestry", lambda pid: {pid})
    r = Responder(arm=True, log_path=tmp_path / "r.log", signaller=FakeSig(), self_pid=99999)
    assert r.is_protected(7777) is True
