import json
import os
import socket
import struct
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path

import pytest
from test_persistence_acceptance import native_report

from aegisx_launcher import persistence_verification as verification
from aegisx_launcher.persistence_installer import ArtifactInspection

_NATIVE = r"""
import json, os, struct, sys, time
report = json.loads(sys.argv[1])
mode = sys.argv[2]
nonce = 'c' * 32
def send(value):
    raw = json.dumps(value).encode()
    sys.stdout.buffer.write(struct.pack('!I', len(raw)) + raw)
    sys.stdout.buffer.flush()
def receive(op):
    size = struct.unpack('!I', sys.stdin.buffer.read(4))[0]
    value = json.loads(sys.stdin.buffer.read(size))
    assert value == dict(version=1, operation=op, nonce=nonce)
if mode == 'early': sys.exit(2)
send(dict(version=1, phase='READY', nonce=nonce))
if mode == 'silent': time.sleep(0.3); sys.exit(3)
receive('OBSERVE')
if mode == 'overflow':
    sys.stdout.buffer.write(struct.pack('!I', 4*1024*1024+1))
    sys.stdout.buffer.flush()
    sys.exit(3)
send(dict(version=1, phase='OBSERVED', nonce=('d'*32 if mode=='nonce' else nonce), evidence=report))
if mode == 'exit': sys.exit(3)
receive('FINISH')
assert sys.stdin.buffer.read(1) == b''
send(dict(version=1, phase='FINISHED', nonce=nonce))
if mode == 'extra':
    sys.stdout.buffer.write(b'x'); sys.stdout.buffer.flush()
if mode == 'nonzero': sys.exit(3)
"""


def owned_native(mode: str = "ok") -> tuple[subprocess.Popen[bytes], verification.ExpectedRelease]:
    now = verification._clock_ns()
    report = native_report()
    report["started_boottime_ns"] = now
    report["observed_boottime_ns"] = now
    expected = verification.ExpectedRelease(
        "a" * 64, "b" * 64, "11111111-1111-4111-8111-111111111111", now - 1_000_000
    )
    process = subprocess.Popen(  # noqa: S603 - owned harmless test program
        [sys.executable, "-c", _NATIVE, json.dumps(report), mode],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    return process, expected


def test_coordinates_real_native_pipes_and_collector_socket_before_returning_partial_result() -> (
    None
):
    process, expected = owned_native()
    client, server = socket.socketpair()
    errors: list[BaseException] = []

    def collector() -> None:
        try:
            header = server.recv(4)
            size = struct.unpack("!I", header)[0]
            request = json.loads(server.recv(size))
            assert request == {"protocol_version": 1, "operation": "snapshot"}
            raw = b'{"protocol_version":1,"fixture":"raw response, not acceptance"}'
            server.sendall(struct.pack("!I", len(raw)) + raw)
        except BaseException as error:
            errors.append(error)
        finally:
            server.close()

    worker = threading.Thread(target=collector)
    worker.start()
    result = verification._coordinate(process, lambda: client, expected)
    worker.join(timeout=2)
    assert not worker.is_alive() and not errors
    assert result.proof.processes.scanner_pid == 402
    assert json.loads(result.snapshot_payload)["fixture"] == "raw response, not acceptance"
    assert process.returncode == 0
    assert process.stdin is not None and process.stdin.closed
    assert process.stdout is not None and process.stdout.closed
    assert not isinstance(result, str)


@pytest.mark.parametrize("mode", ["overflow", "nonce", "exit", "extra", "nonzero"])
def test_protocol_failure_never_returns_acceptance_or_signals_a_target(mode: str) -> None:
    process, expected = owned_native(mode)
    client, server = socket.socketpair()
    # Supply the normal response in advance so malformed FINISH/exit paths run.
    raw = b'{"protocol_version":1}'
    server.sendall(struct.pack("!I", len(raw)) + raw)
    try:
        with pytest.raises(verification.VerificationCompletionUnknown) as failure:
            verification._coordinate(process, lambda: client, expected)
        assert failure.value.process is process
    finally:
        server.close()
        client.close()
        process.wait(timeout=2)  # Own unprivileged fixture, never an observed PID.


def test_completed_pre_ready_refusal_never_opens_collector() -> None:
    process, expected = owned_native("early")

    def forbidden_connect() -> socket.socket:
        raise AssertionError("collector opened before READY")

    with pytest.raises(verification.VerificationRejected):
        verification._coordinate(process, forbidden_connect, expected)
    assert process.returncode == 2


def test_silent_native_has_bounded_unknown_completion_without_killing_wrapper() -> None:
    process, expected = owned_native("silent")
    expected = replace(expected, started_ns=expected.started_ns - 11_900_000_000)
    client, server = socket.socketpair()
    try:
        with pytest.raises(verification.VerificationCompletionUnknown) as failure:
            verification._coordinate(process, lambda: client, expected)
        assert failure.value.process is process
        assert process.poll() is None
    finally:
        client.close()
        server.close()
        process.wait(timeout=2)


def test_current_user_peer_is_not_mistaken_for_root_collector() -> None:
    client, server = socket.socketpair()
    try:
        if os.getuid() == 0:
            pytest.skip("fixture expects ordinary test user")
        with pytest.raises(verification.VerificationRejected):
            verification._check_peer(client)
    finally:
        client.close()
        server.close()


def test_no_consent_does_not_authenticate_spawn_or_touch_installed_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden() -> None:
        raise AssertionError("privileged preparation before consent")

    monkeypatch.setattr(verification, "_authenticate", forbidden)
    with pytest.raises(verification.VerificationRejected, match="consent"):
        verification.InstalledVerifier().acquire()


def test_root_coordinator_is_rejected_before_authentication(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(verification.os, "getuid", lambda: 0)
    with pytest.raises(verification.VerificationRejected, match="ordinary"):
        verification.InstalledVerifier().acquire(confirmed=True)


def installed_boundary_without_privilege(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace external installed trust/auth only; keep acquire ownership/error logic real."""
    actual_lstat = Path.lstat
    fixture_stat = Path("/usr/bin/true").stat()
    monkeypatch.setattr(
        Path,
        "lstat",
        lambda path: (
            fixture_stat if str(path).startswith("/usr/libexec/aegisx/") else actual_lstat(path)
        ),
    )
    monkeypatch.setattr(verification, "_trusted_host_path", lambda path: path)
    monkeypatch.setattr(
        verification,
        "_inspect_file",
        lambda *args, **kwargs: ArtifactInspection("a" * 64, None, ()),
    )
    monkeypatch.setattr(verification, "inspect_runtime", lambda artifact: ())
    monkeypatch.setattr(verification, "_authenticate", lambda: None)


def test_final_signal_restore_cannot_overwrite_unknown_completion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installed_boundary_without_privilege(monkeypatch)
    process, _expected = owned_native("early")
    monkeypatch.setattr(verification, "_OwnedNative", lambda: process)

    def unknown(*args: object) -> None:
        raise verification.VerificationCompletionUnknown(process)

    monkeypatch.setattr(verification, "_coordinate", unknown)
    calls = 0

    def mask(*args: object) -> set[int]:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise KeyboardInterrupt
        return set()

    monkeypatch.setattr(verification.signal, "pthread_sigmask", mask)
    try:
        with pytest.raises(BaseException) as error:
            verification.InstalledVerifier().acquire(confirmed=True)
        assert isinstance(error.value, verification.VerificationCompletionUnknown)
        assert error.value.process is process
        assert process.stdin is not None and process.stdin.closed
        assert process.stdout is not None and process.stdout.closed
    finally:
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()
        process.wait(timeout=2)


def test_interrupt_during_handle_transfer_closes_pipes_but_preserves_owned_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installed_boundary_without_privilege(monkeypatch)
    process, _expected = owned_native("early")
    monkeypatch.setattr(verification, "_OwnedNative", lambda: process)
    calls = 0

    def mask(*args: object) -> set[int]:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise KeyboardInterrupt
        return set()

    monkeypatch.setattr(verification.signal, "pthread_sigmask", mask)
    try:
        with pytest.raises(BaseException) as error:
            verification.InstalledVerifier().acquire(confirmed=True)
        assert isinstance(error.value, verification.VerificationCompletionUnknown)
        assert error.value.process is process
        assert process.stdin is not None and process.stdin.closed
        assert process.stdout is not None and process.stdout.closed
    finally:
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()
        process.wait(timeout=2)


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, OSError])
def test_constructor_owned_process_survives_final_restore_failure(
    monkeypatch: pytest.MonkeyPatch,
    interrupt: type[BaseException],
) -> None:
    installed_boundary_without_privilege(monkeypatch)
    process, _expected = owned_native("early")

    def constructor() -> None:
        raise verification.VerificationCompletionUnknown(process)

    monkeypatch.setattr(verification, "_OwnedNative", constructor)
    calls = 0

    def mask(*args: object) -> set[int]:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise interrupt()
        return set()

    monkeypatch.setattr(verification.signal, "pthread_sigmask", mask)
    try:
        with pytest.raises(BaseException) as error:
            verification.InstalledVerifier().acquire(confirmed=True)
        assert isinstance(error.value, verification.VerificationCompletionUnknown)
        assert error.value.process is process
        assert process.stdin is not None and process.stdin.closed
        assert process.stdout is not None and process.stdout.closed
    finally:
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()
        process.wait(timeout=2)


def test_public_acquire_preserves_completed_initialization_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installed_boundary_without_privilege(monkeypatch)
    process, _expected = owned_native("early")
    monkeypatch.setattr(verification, "_OwnedNative", lambda: process)
    try:
        with pytest.raises(verification.VerificationRejected, match="initialization refused"):
            verification.InstalledVerifier().acquire(confirmed=True)
        assert process.returncode == 2
        assert process.stdin is not None and process.stdin.closed
        assert process.stdout is not None and process.stdout.closed
    finally:
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()
        process.wait(timeout=2)


def test_restore_failure_after_confirmed_refusal_still_requires_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installed_boundary_without_privilege(monkeypatch)
    process, _expected = owned_native("early")
    monkeypatch.setattr(verification, "_OwnedNative", lambda: process)
    calls = 0

    def mask(*args: object) -> set[int]:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise OSError("fixture restore failed")
        return set()

    monkeypatch.setattr(verification.signal, "pthread_sigmask", mask)
    try:
        with pytest.raises(verification.VerificationCompletionUnknown) as error:
            verification.InstalledVerifier().acquire(confirmed=True)
        assert error.value.process is process
        assert process.returncode == 2
    finally:
        process.wait(timeout=2)


def test_reap_rechecks_boottime_after_simulated_suspend_without_killing_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])
    original_wait = process.wait
    now = 1_000_000_000
    waits: list[float] = []

    def wait(timeout: float | None = None) -> int:
        nonlocal now
        assert timeout is not None
        waits.append(timeout)
        try:
            return original_wait(timeout=timeout)
        finally:
            now = 20_000_000_000  # BOOTTIME advances through suspend; monotonic need not.

    monkeypatch.setattr(process, "wait", wait)
    monkeypatch.setattr(verification, "_clock_ns", lambda: now)
    try:
        with pytest.raises(verification.VerificationRejected, match="deadline"):
            verification._wait_process(process, 13_000_000_000)
        assert waits and max(waits) <= 0.1
        assert original_wait(timeout=2) == 0
    finally:
        original_wait(timeout=2)
