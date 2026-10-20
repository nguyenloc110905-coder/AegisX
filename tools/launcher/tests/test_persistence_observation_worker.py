import json
import os
import signal
import subprocess
import sys
from dataclasses import asdict
from time import monotonic

import pytest
from test_persistence_process_observer import capture, group, owned_child, start_ticks

from aegisx_launcher import persistence_observation_worker as worker
from aegisx_launcher.persistence_observation_worker import capture_with_worker
from aegisx_launcher.persistence_process_observer import ProcessObservationError


def test_worker_captures_real_metadata_and_leaves_target_running() -> None:
    with owned_child() as (process, _channel):
        result = capture_with_worker(
            process.pid,
            expected_start_ticks=start_ticks(process.pid),
            expected_cgroup=group(process.pid),
            deadline=monotonic() + 1.5,
        )
        assert result.before.stat.startswith(f"{process.pid} (")
        assert result.after.stat.startswith(f"{process.pid} (")
        assert result.before.fd_targets == ((3, os.readlink(f"/proc/{process.pid}/fd/3")),)
        assert process.poll() is None


def fake_worker(monkeypatch: pytest.MonkeyPatch, source: str) -> list[subprocess.Popen[bytes]]:
    children: list[subprocess.Popen[bytes]] = []

    def spawn(pid: int, start: int, group: str, deadline: float) -> subprocess.Popen[bytes]:
        process = subprocess.Popen(  # noqa: S603
            (sys.executable, "-I", "-c", source),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        children.append(process)
        return process

    monkeypatch.setattr(worker, "_spawn_worker", spawn)
    return children


@pytest.mark.parametrize(
    "source",
    [
        "import time; time.sleep(30)",
        "import os,time; os.write(1,b'{'); time.sleep(30)",
        "import os,time; os.close(1); time.sleep(30)",
    ],
)
def test_silent_partial_or_stdout_closed_worker_cannot_hang_parent(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> None:
    with owned_child() as (process, _channel):
        children = fake_worker(monkeypatch, source)
        started = monotonic()
        with pytest.raises(ProcessObservationError):
            capture_with_worker(
                process.pid,
                expected_start_ticks=start_ticks(process.pid),
                expected_cgroup=group(process.pid),
                deadline=started + 0.3,
            )
        assert monotonic() - started < 1.5
        assert len(children) == 1 and children[0].returncode is not None
        assert process.poll() is None


@pytest.mark.parametrize(
    "source",
    [
        "import os; os.write(1,b'not-json')",
        "import sys; sys.exit(2)",
        "import os; os.write(1,b'{\"version\":2}')",
        'import os; os.write(1,b\'{"version":1,"version":1}\')',
        "import os; os.write(1,b'x'*1048577)",
    ],
)
def test_failed_malformed_or_oversized_result_is_not_evidence(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> None:
    with owned_child() as (process, _channel):
        children = fake_worker(monkeypatch, source)
        with pytest.raises(ProcessObservationError):
            capture_with_worker(
                process.pid,
                expected_start_ticks=start_ticks(process.pid),
                expected_cgroup=group(process.pid),
                deadline=monotonic() + 1,
            )
        assert len(children) == 1 and children[0].returncode is not None
        assert process.poll() is None


def test_root_parent_cannot_start_editable_python_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    children = fake_worker(monkeypatch, "raise AssertionError('must not start')")
    with pytest.raises(ProcessObservationError, match="unprivileged"):
        capture_with_worker(
            os.getpid(),
            expected_start_ticks=1,
            expected_cgroup="/fixture",
            deadline=monotonic() + 1,
        )
    assert not children


def test_output_flood_is_cut_off_by_size_not_just_eventual_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, _channel):
        children = fake_worker(monkeypatch, "import os\nwhile True: os.write(1,b'x'*16384)")
        with pytest.raises(ProcessObservationError, match="output exceeds bound"):
            capture_with_worker(
                process.pid,
                expected_start_ticks=start_ticks(process.pid),
                expected_cgroup=group(process.pid),
                deadline=monotonic() + 1,
            )
        assert children[0].returncode is not None
        assert children[0].stdout is not None and children[0].stdout.closed
        assert process.poll() is None


@pytest.mark.parametrize("damage", ["pid", "group", "namespace", "version", "extra", "nul-target"])
def test_structured_but_conflicting_worker_result_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
    damage: str,
) -> None:
    with owned_child() as (process, _channel):
        payload = {"version": 1, **asdict(capture(process.pid))}
        # This is valid kernel-fixture INPUT to the codec; expectations are not
        # computed by its decoder. Damage one independent literal at a time.
        if damage == "pid":
            payload["before"]["stat"] = payload["before"]["stat"].replace(
                str(process.pid), "999", 1
            )
        elif damage == "group":
            payload["after"]["cgroup"] = "0::/foreign\n"
        elif damage == "namespace":
            payload["after"]["namespaces"] = (("user", "user:[1]"),) * 4
        elif damage == "version":
            payload["version"] = True
        elif damage == "extra":
            payload["unapproved"] = "field"
        else:
            payload["before"]["fd_targets"] = ((3, "socket:[1]\0hidden"),)
        source = f"import os; os.write(1,{json.dumps(payload).encode()!r})"
        children = fake_worker(monkeypatch, source)
        with pytest.raises(ProcessObservationError, match="invalid"):
            capture_with_worker(
                process.pid,
                expected_start_ticks=start_ticks(process.pid),
                expected_cgroup=group(process.pid),
                deadline=monotonic() + 1,
            )
        assert children[0].returncode == 0


def test_valid_json_without_worker_exit_is_not_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    with owned_child() as (process, _channel):
        payload = json.dumps({"version": 1, **asdict(capture(process.pid))}).encode()
        children = fake_worker(
            monkeypatch, f"import os,time; os.write(1,{payload!r}); os.close(1); time.sleep(30)"
        )
        with pytest.raises(ProcessObservationError):
            capture_with_worker(
                process.pid,
                expected_start_ticks=start_ticks(process.pid),
                expected_cgroup=group(process.pid),
                deadline=monotonic() + 0.3,
            )
        assert children[0].returncode is not None


def test_interrupt_reaps_own_worker_and_preserves_observed_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, _channel):
        children = fake_worker(monkeypatch, "import time; time.sleep(30)")

        def interrupt(child: subprocess.Popen[bytes], deadline: float) -> bytes:
            raise KeyboardInterrupt

        monkeypatch.setattr(worker, "_collect", interrupt)
        with pytest.raises(KeyboardInterrupt):
            capture_with_worker(
                process.pid,
                expected_start_ticks=start_ticks(process.pid),
                expected_cgroup=group(process.pid),
                deadline=monotonic() + 1,
            )
        assert children[0].returncode is not None
        assert children[0].stdout is not None and children[0].stdout.closed
        assert process.poll() is None


def test_unconfirmed_cleanup_is_explicit_and_retains_owned_process_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, _channel):
        children = fake_worker(monkeypatch, "import time; time.sleep(30)")
        original_spawn = worker._spawn_worker
        real_waits = []

        def uncertain_spawn(
            pid: int, start: int, group: str, deadline: float
        ) -> subprocess.Popen[bytes]:
            child = original_spawn(pid, start, group, deadline)
            real_waits.append(child.wait)

            def uncertain_wait(timeout: float | None = None) -> int:
                raise subprocess.TimeoutExpired("owned-fixture", timeout)

            monkeypatch.setattr(child, "wait", uncertain_wait)
            return child

        monkeypatch.setattr(worker, "_spawn_worker", uncertain_spawn)
        try:
            with pytest.raises(worker.ObservationCleanupError) as error:
                capture_with_worker(
                    process.pid,
                    expected_start_ticks=start_ticks(process.pid),
                    expected_cgroup=group(process.pid),
                    deadline=monotonic() + 0.3,
                )
            assert error.value.worker is children[0]
            assert children[0].stdout is not None and children[0].stdout.closed
            assert process.poll() is None
        finally:
            if real_waits:
                real_waits[0](timeout=3)  # Real child was SIGKILLed; confirm fixture cleanup.


@pytest.mark.parametrize("blocked_alarm", [False, True])
def test_internal_worker_self_timer_exits_even_without_parent_enforcement(
    blocked_alarm: bool,
) -> None:
    with owned_child() as (process, _channel):
        args = [
            str(process.pid),
            str(start_ticks(process.pid)),
            group(process.pid),
            str(monotonic() + 0.5),
        ]
        source = (
            "import time\nfrom aegisx_launcher import persistence_observation_worker as w\n"
            "w.capture_process_evidence=lambda *a,**k: time.sleep(30)\n"
            f"w._main({args!r})\n"
        )
        previous = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGALRM} if blocked_alarm else set()
        )
        try:
            child = subprocess.Popen(  # noqa: S603
                (sys.executable, "-I", "-c", source), stdout=subprocess.PIPE
            )
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
        try:
            output, _ = child.communicate(timeout=2)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
            if child.stdout is not None:
                child.stdout.close()
        assert child.returncode == -signal.SIGALRM
        assert output == b""
        assert process.poll() is None


@pytest.mark.parametrize("interruption", [KeyboardInterrupt, SystemExit])
def test_cleanup_interruption_retains_owned_handle(
    monkeypatch: pytest.MonkeyPatch, interruption: type[BaseException]
) -> None:
    children = fake_worker(monkeypatch, "import time; time.sleep(30)")
    waits = []

    def collect(child: subprocess.Popen[bytes], deadline: float) -> bytes:
        waits.append(child.wait)

        def interrupted(timeout: float | None = None) -> int:
            raise interruption

        monkeypatch.setattr(child, "wait", interrupted)
        raise ProcessObservationError("fixture refuses result")

    monkeypatch.setattr(worker, "_collect", collect)
    try:
        with pytest.raises(worker.ObservationCleanupError) as error:
            capture_with_worker(
                os.getpid(),
                expected_start_ticks=start_ticks(os.getpid()),
                expected_cgroup=group(os.getpid()),
                deadline=monotonic() + 1,
            )
        assert error.value.worker is children[0]
    finally:
        if waits:
            waits[0](timeout=3)


def test_interrupted_constructor_cleans_created_child_and_restores_parent_mask(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = subprocess.Popen._execute_child
    children = []
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, set())

    def interrupted(self: subprocess.Popen[bytes], *args: object, **kwargs: object) -> None:
        original(self, *args, **kwargs)
        children.append(self)
        raise KeyboardInterrupt

    monkeypatch.setattr(subprocess.Popen, "_execute_child", interrupted)
    try:
        with pytest.raises(KeyboardInterrupt):
            capture_with_worker(
                os.getpid(),
                expected_start_ticks=start_ticks(os.getpid()),
                expected_cgroup=group(os.getpid()),
                deadline=monotonic() + 1,
            )
        assert len(children) == 1
        assert children[0].returncode is not None
        assert children[0].stdout is not None and children[0].stdout.closed
        assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == previous
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
            if child.stdout is not None:
                child.stdout.close()


def test_ctrl_c_during_handle_transfer_is_deferred_until_cleanup_owns_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    children = fake_worker(monkeypatch, "import time; time.sleep(30)")
    original_spawn = worker._spawn_worker
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, set())

    def interrupted_transfer(
        pid: int, start: int, group: str, deadline: float
    ) -> subprocess.Popen[bytes]:
        child = original_spawn(pid, start, group, deadline)
        os.kill(os.getpid(), signal.SIGINT)
        return child

    monkeypatch.setattr(worker, "_spawn_worker", interrupted_transfer)
    try:
        with pytest.raises(KeyboardInterrupt):
            capture_with_worker(
                os.getpid(),
                expected_start_ticks=start_ticks(os.getpid()),
                expected_cgroup=group(os.getpid()),
                deadline=monotonic() + 1,
            )
        assert children[0].returncode is not None
        assert children[0].stdout is not None and children[0].stdout.closed
        assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == previous
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
            if child.stdout is not None:
                child.stdout.close()


def test_worker_start_failure_is_sanitized_without_touching_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with owned_child() as (process, _channel):

        def denied(pid: int, start: int, group: str, deadline: float) -> subprocess.Popen[bytes]:
            raise PermissionError("SYNTHETIC_SECRET_FROM_OS")

        monkeypatch.setattr(worker, "_spawn_worker", denied)
        with pytest.raises(ProcessObservationError, match="could not be started") as error:
            capture_with_worker(
                process.pid,
                expected_start_ticks=start_ticks(process.pid),
                expected_cgroup=group(process.pid),
                deadline=monotonic() + 1,
            )
        assert "SYNTHETIC_SECRET_FROM_OS" not in str(error.value)
        assert process.poll() is None


@pytest.mark.parametrize("deadline", [0, float("nan"), float("inf"), 10**1000])
def test_invalid_worker_budget_is_refused_before_child_creation(
    monkeypatch: pytest.MonkeyPatch,
    deadline: float,
) -> None:
    children = fake_worker(monkeypatch, "raise AssertionError('must not spawn')")
    with pytest.raises(ProcessObservationError):
        capture_with_worker(
            os.getpid(), expected_start_ticks=1, expected_cgroup="/fixture", deadline=deadline
        )
    assert not children
