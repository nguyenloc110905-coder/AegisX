"""Response safety contracts using only fake /proc and injected signallers."""
from io import StringIO
from types import SimpleNamespace

import pytest
from aegisx_api.operator import respond


@pytest.mark.parametrize("mapping,expected", [
    ({7: "Name: test\nPPid: 4\n", 4: "PPid: 1\n", 1: "PPid: 0\n"}, {7, 4, 1}),
    ({7: "PPid: 7\n"}, {7}), ({}, {7}), ({7: "Name: no-parent\n"}, {7}),
])
def test_ancestry_is_bounded_and_keeps_known_protected_processes(monkeypatch, mapping, expected):
    """Parent chains, cycles and unreadable /proc terminate while preserving all known protected process IDs."""
    def fake_open(path, **kwargs):
        pid = int(path.split("/")[2])
        if pid not in mapping:
            raise OSError("unreadable synthetic process")
        return StringIO(mapping[pid])
    monkeypatch.setattr(respond, "open", fake_open, raising=False)
    assert respond._ancestry(7) == expected
    assert respond._ancestry(0) == set()


@pytest.mark.parametrize("target,expected", [("/usr/bin/tool (deleted)", "tool"), (None, "")])
def test_process_name_lookup_never_invents_an_unreadable_identity(monkeypatch, target, expected):
    """Deleted executable suffix is normalized; unreadable executable remains unknown and therefore protected."""
    def readlink(path):
        assert path == "/proc/42/exe"
        if target is None:
            raise OSError("synthetic inaccessible executable")
        return target
    monkeypatch.setattr(respond, "os", SimpleNamespace(readlink=readlink))
    assert respond._proc_name(42) == expected


@pytest.mark.parametrize("content,expected", [("42 (name with spaces) T 1 2 3", "T"), (None, "?")])
def test_process_state_preserves_parenthesized_names_and_unknown_state(monkeypatch, content, expected):
    """State parsing tolerates spaces in comm; unreadable state is unknown rather than a false running/stopped result."""
    def fake_open(path, **kwargs):
        assert path == "/proc/42/stat"
        if content is None:
            raise OSError("synthetic unavailable state")
        return StringIO(content)
    monkeypatch.setattr(respond, "open", fake_open, raising=False)
    assert respond.proc_state(42) == expected


@pytest.mark.parametrize("error_type", [ProcessLookupError, PermissionError, OSError])
def test_signal_failure_does_not_claim_freeze_or_thaw(tmp_path, monkeypatch, error_type):
    """Injected signal failures cannot count a successful freeze or discard a still-recorded frozen process; no real signal is sent."""
    monkeypatch.setattr(respond, "_ancestry", lambda pid: {1})
    def denied(pid, signal):
        raise error_type("synthetic signal failure")
    responder = respond.Responder(arm=True, self_pid=42, signaller=denied, log_path=tmp_path / "audit.log")
    assert responder.freeze(99, "synthetic", 95) is False
    assert responder.froze == 0 and not responder.frozen
    responder.frozen[99] = "already recorded"
    assert responder.thaw(99) is False
    assert responder.frozen == {99: "already recorded"}
    assert "freeze-failed" in responder.log_path.read_text()
    assert "froze=0" in responder.summary() and "ARMED" in responder.summary()


def test_unwritable_audit_log_does_not_fabricate_success(tmp_path, monkeypatch):
    """An audit write failure is bounded and cannot turn a denied injected signal into success."""
    monkeypatch.setattr(respond, "_ancestry", lambda pid: {1})
    def denied(pid, signal):
        raise PermissionError("synthetic denial")
    responder = respond.Responder(signaller=denied, self_pid=42, log_path=tmp_path)
    assert responder.freeze(99) is False  # path is a directory, so append fails safely.
    assert responder.froze == 0 and "dry-run" in responder.summary()
