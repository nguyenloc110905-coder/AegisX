import errno
import os
import socket
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from time import monotonic

import pytest

from aegisx_launcher import persistence_process_observer as observer
from aegisx_launcher.persistence_process_observer import (
    ProcessObservationError,
    capture_process_evidence,
)
from aegisx_launcher.persistence_process_proof import ProcessEvidence

# Own harmless child: keep only FD 3, acknowledge readiness, wait for our byte.
# No privilege, shell, network listener or host configuration changes.
CHILD = """
import os, sys
fd = int(sys.argv[1])
os.dup2(fd, 3, inheritable=False)
if fd != 3: os.close(fd)
for item in (0, 1, 2):
    try: os.close(item)
    except OSError: pass
if sys.argv[2] == 'extra':
    outside = os.open('/', os.O_PATH)
    os.dup2(outside, 4)
    if outside != 4: os.close(outside)
os.write(3, b'R')
os.read(3, 1)
"""


@contextmanager
def owned_child(*, extra: bool = False) -> Iterator[tuple[subprocess.Popen[bytes], socket.socket]]:
    parent, child = socket.socketpair()
    with parent, child:
        parent.settimeout(3)
        process = subprocess.Popen(  # noqa: S603
            (
                sys.executable,
                "-I",
                "-c",
                CHILD,
                str(child.fileno()),
                "extra" if extra else "normal",
            ),
            pass_fds=(child.fileno(),),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        child.close()
        try:
            assert parent.recv(1) == b"R"
            yield process, parent
        finally:
            if process.poll() is None:
                try:
                    parent.sendall(b"X")
                    process.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired):
                    process.kill()  # Only our own unreaped child, never caller-supplied PID.
                    process.wait(timeout=3)


def start_ticks(pid: int) -> int:
    # Hand-read field 22; do not use the production parser to derive expectations.
    return int(Path(f"/proc/{pid}/stat").read_text().rpartition(") ")[2].split()[19])


def group(pid: int) -> str:
    return Path(f"/proc/{pid}/cgroup").read_text().strip().removeprefix("0::")


def capture(pid: int) -> ProcessEvidence:
    return capture_process_evidence(
        pid,
        expected_start_ticks=start_ticks(pid),
        expected_cgroup=group(pid),
        deadline=monotonic() + 1,
    )


def test_capture_reads_two_real_samples_of_our_live_child_without_following_its_socket() -> None:
    with owned_child() as (process, _channel):
        result = capture(process.pid)
        for sample in (result.before, result.after):
            assert sample.stat.startswith(f"{process.pid} (")
            assert f"Pid:\t{process.pid}\n" in sample.status
            assert sample.fd_targets == ((3, os.readlink(f"/proc/{process.pid}/fd/3")),)
            assert len(sample.namespaces) == 4
            assert sample.cgroup == f"0::{group(process.pid)}\n"
            assert "ino:" in sample.fdinfo
        assert process.poll() is None


@pytest.mark.parametrize("pid", [0, -1, True, 2**31, "../1"])
def test_invalid_pid_is_refused(pid: int) -> None:
    with pytest.raises(ProcessObservationError):
        capture_process_evidence(
            pid, expected_start_ticks=1, expected_cgroup="/fixture", deadline=monotonic() + 1
        )


def test_wrong_incarnation_is_refused_without_killing_target() -> None:
    with owned_child() as (process, _channel):
        with pytest.raises(ProcessObservationError):
            capture_process_evidence(
                process.pid,
                expected_start_ticks=start_ticks(process.pid) + 1,
                expected_cgroup=group(process.pid),
                deadline=monotonic() + 1,
            )
        assert process.poll() is None


def test_unexpected_cgroup_is_not_owned_evidence() -> None:
    with owned_child() as (process, _channel):
        with pytest.raises(ProcessObservationError):
            capture_process_evidence(
                process.pid,
                expected_start_ticks=start_ticks(process.pid),
                expected_cgroup="/foreign",
                deadline=monotonic() + 1,
            )


@pytest.mark.parametrize("offset", [-1, 0, 60, float("nan"), float("inf")])
def test_expired_or_unbounded_budget_is_refused(offset: float) -> None:
    with pytest.raises(ProcessObservationError):
        capture_process_evidence(
            os.getpid(),
            expected_start_ticks=start_ticks(os.getpid()),
            expected_cgroup=group(os.getpid()),
            deadline=monotonic() + offset,
        )


def test_extra_outside_descriptor_is_not_silently_omitted() -> None:
    with owned_child(extra=True) as (process, _channel):
        with pytest.raises(ProcessObservationError):
            capture(process.pid)


def test_no_pidfd_support_must_not_fall_back_to_pid_only(monkeypatch: pytest.MonkeyPatch) -> None:
    def unsupported(pid: int, flags: int = 0) -> int:
        raise OSError(errno.ENOSYS, "unsupported")

    monkeypatch.setattr(os, "pidfd_open", unsupported)
    with owned_child() as (process, _channel):
        with pytest.raises(ProcessObservationError):
            capture(process.pid)


def test_repeated_captures_release_all_owned_descriptors() -> None:
    with owned_child() as (process, _channel):
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(3):
            capture(process.pid)
        assert len(os.listdir("/proc/self/fd")) == before


def test_process_exit_during_read_cannot_return_partial_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, channel):
        original = os.read
        exited = False
        count = len(os.listdir("/proc/self/fd"))

        def exit_during_read(fd: int, size: int) -> bytes:
            nonlocal exited
            if os.readlink(f"/proc/self/fd/{fd}").endswith("/status") and not exited:
                exited = True
                channel.sendall(b"X")
                process.wait(timeout=3)
            return original(fd, size)

        monkeypatch.setattr(os, "read", exit_during_read)
        with pytest.raises(ProcessObservationError):
            capture(process.pid)
        assert exited
        assert len(os.listdir("/proc/self/fd")) == count


def test_permission_denial_does_not_leak_raw_errors_or_retry_as_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, _channel):
        original = os.open
        count = len(os.listdir("/proc/self/fd"))

        def denied(path, flags, mode=0o777, *, dir_fd=None):  # type: ignore[no-untyped-def]
            if path == "ns":
                raise PermissionError("SYNTHETIC_SENSITIVE_DIAGNOSTIC")
            return original(path, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(os, "open", denied)
        with pytest.raises(ProcessObservationError) as error:
            capture(process.pid)
        assert "SYNTHETIC_SENSITIVE_DIAGNOSTIC" not in str(error.value)
        assert error.value.__suppress_context__
        assert len(os.listdir("/proc/self/fd")) == count
        assert process.poll() is None


def test_fake_proc_directory_cannot_supply_kernel_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, _channel):
        original = os.open

        def fake_proc(path, flags, mode=0o777, *, dir_fd=None):  # type: ignore[no-untyped-def]
            return original(tmp_path if path == "/proc" else path, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(os, "open", fake_proc)
        with pytest.raises(ProcessObservationError, match="filesystem"):
            capture(process.pid)


def test_oversized_kernel_read_is_bounded_and_releases_descriptors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, _channel):
        original = os.read
        consumed = 0
        count = len(os.listdir("/proc/self/fd"))

        def oversized_status(fd: int, size: int) -> bytes:
            nonlocal consumed
            if os.readlink(f"/proc/self/fd/{fd}").endswith("/status"):
                consumed += size
                return b"x" * size
            return original(fd, size)

        monkeypatch.setattr(os, "read", oversized_status)
        with pytest.raises(ProcessObservationError, match="bound"):
            capture(process.pid)
        assert consumed == 65537
        assert len(os.listdir("/proc/self/fd")) == count


def test_budget_expiring_during_read_invalidates_observation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, _channel):
        original = os.read
        expired = False

        def slow_status(fd: int, size: int) -> bytes:
            nonlocal expired
            result = original(fd, size)
            if os.readlink(f"/proc/self/fd/{fd}").endswith("/status"):
                expired = True
            return result

        monkeypatch.setattr(os, "read", slow_status)
        monkeypatch.setattr(observer, "monotonic", lambda: monotonic() + (10 if expired else 0))
        with pytest.raises(ProcessObservationError, match="budget"):
            capture(process.pid)
        assert expired


def test_namespace_replacement_is_detected_against_pinned_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, _channel):
        original = os.readlink

        def changed_link(path, *, dir_fd=None):  # type: ignore[no-untyped-def]
            if path == "net":
                return "net:[1]"
            return original(path, dir_fd=dir_fd)

        monkeypatch.setattr(os, "readlink", changed_link)
        with pytest.raises(ProcessObservationError, match="namespace changed"):
            capture(process.pid)


def test_proc_metadata_must_be_bound_to_the_live_pidfd(monkeypatch: pytest.MonkeyPatch) -> None:
    with owned_child() as (process, _channel):
        original = os.read
        injected = False

        def different_pid_namespace(fd: int, size: int) -> bytes:
            nonlocal injected
            raw = original(fd, size)
            if "/fdinfo/" in os.readlink(f"/proc/self/fd/{fd}"):
                marker = f"\nPid:\t{process.pid}\n".encode()
                if marker in raw:
                    injected = True
                    return raw.replace(marker, f"\nPid:\t{process.pid + 1}\n".encode())
            return raw

        monkeypatch.setattr(os, "read", different_pid_namespace)
        with pytest.raises(ProcessObservationError):
            capture(process.pid)
        assert injected


def test_interrupt_closes_all_pins_without_touching_target(monkeypatch: pytest.MonkeyPatch) -> None:
    with owned_child() as (process, _channel):
        original = os.read
        count = len(os.listdir("/proc/self/fd"))

        def interrupt(fd: int, size: int) -> bytes:
            if os.readlink(f"/proc/self/fd/{fd}").endswith("/status"):
                raise KeyboardInterrupt
            return original(fd, size)

        monkeypatch.setattr(os, "read", interrupt)
        with pytest.raises(KeyboardInterrupt):
            capture(process.pid)
        assert len(os.listdir("/proc/self/fd")) == count
        assert process.poll() is None


@pytest.mark.parametrize("uid,euid", [(0, 0), (1000, 0)])
def test_python_observer_refuses_root_and_set_id_execution(
    monkeypatch: pytest.MonkeyPatch,
    uid: int,
    euid: int,
) -> None:
    monkeypatch.setattr(os, "getuid", lambda: uid)
    monkeypatch.setattr(os, "geteuid", lambda: euid)
    with pytest.raises(ProcessObservationError, match="unprivileged"):
        capture_process_evidence(
            os.getpid(),
            expected_start_ticks=1,
            expected_cgroup="/fixture",
            deadline=monotonic() + 1,
        )


@pytest.mark.parametrize("kind", ["set-gid", "saved-uid", "saved-gid"])
def test_retained_or_group_privileges_are_refused_before_opening_pidfd(
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    if kind == "set-gid":
        monkeypatch.setattr(os, "getgid", lambda: 1000)
        monkeypatch.setattr(os, "getegid", lambda: 0)
    elif kind == "saved-uid":
        monkeypatch.setattr(os, "getresuid", lambda: (os.getuid(), os.geteuid(), 0))
    else:
        monkeypatch.setattr(os, "getresgid", lambda: (os.getgid(), os.getegid(), 0))

    def never_open(pid: int, flags: int = 0) -> int:
        raise AssertionError("must refuse the privileged interpreter before probing a process")

    monkeypatch.setattr(os, "pidfd_open", never_open)
    with pytest.raises(ProcessObservationError, match="unprivileged"):
        capture_process_evidence(
            os.getpid(),
            expected_start_ticks=1,
            expected_cgroup="/fixture",
            deadline=monotonic() + 1,
        )


def test_non_64_bit_interpreter_is_refused_before_native_statfs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = observer.ctypes.sizeof
    monkeypatch.setattr(
        observer.ctypes,
        "sizeof",
        lambda item: 4 if item is observer.ctypes.c_long else original(item),
    )

    def never_open(pid: int, flags: int = 0) -> int:
        raise AssertionError("must refuse the unsupported ABI before collecting metadata")

    monkeypatch.setattr(os, "pidfd_open", never_open)
    with pytest.raises(ProcessObservationError, match="unsupported"):
        capture_process_evidence(
            os.getpid(),
            expected_start_ticks=1,
            expected_cgroup="/fixture",
            deadline=monotonic() + 1,
        )


def test_astronomical_integer_deadline_is_normal_refusal_before_any_io() -> None:
    with pytest.raises(ProcessObservationError):
        capture_process_evidence(
            os.getpid(), expected_start_ticks=1, expected_cgroup="/fixture", deadline=10**1000
        )
