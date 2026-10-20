"""Owned unprivileged observation worker; no installed sandbox acceptance."""

import json
import os
import selectors
import signal
import subprocess
import sys
from dataclasses import asdict
from time import monotonic

from aegisx_launcher.persistence_process_observer import (
    ProcessObservationError,
    _validate_selection,
    capture_process_evidence,
)
from aegisx_launcher.persistence_process_proof import (
    KernelSample,
    ProcessEvidence,
    ProcessProofError,
    _identity,
    _namespaces,
    _text,
)

_MAX_OUTPUT = 1024 * 1024
_CLEANUP_SECONDS = 0.25


class ObservationCleanupError(ProcessObservationError):
    """Owned worker cleanup could not be confirmed."""

    def __init__(self, worker: subprocess.Popen[bytes]) -> None:
        self.worker = worker  # Retain ownership for controlled later cleanup.
        super().__init__("observation worker cleanup is unconfirmed")


class _OwnedWorker(subprocess.Popen[bytes]):
    """Retain ownership even when Popen initialization is interrupted."""

    def __init__(self, command: tuple[str, ...]) -> None:
        try:
            super().__init__(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd="/",
                close_fds=True,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            )
        except BaseException:
            if getattr(self, "pid", None) is not None:
                _cleanup(self)
            raise


def _spawn_worker(pid: int, start: int, group: str, deadline: float) -> subprocess.Popen[bytes]:
    return _OwnedWorker(
        (
            sys.executable,
            "-I",
            "-m",
            "aegisx_launcher.persistence_observation_worker",
            str(pid),
            str(start),
            group,
            repr(deadline),
        ),
    )


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _sample(value: object) -> KernelSample:
    if not isinstance(value, dict) or set(value) != set(KernelSample.__annotations__):
        raise ValueError
    text = {}
    for key in ("stat", "status", "cgroup", "fdinfo"):
        if not isinstance(value[key], str):
            raise ValueError
        text[key] = _text(value[key])
    links = value["namespaces"]
    if not isinstance(links, list) or len(links) != 4:
        raise ValueError
    namespaces = []
    for item in links:
        if (
            not isinstance(item, list)
            or len(item) != 2
            or not all(isinstance(x, str) for x in item)
        ):
            raise ValueError
        namespaces.append((item[0], item[1]))
    _namespaces(tuple(namespaces))
    targets = value["fd_targets"]
    if (
        not isinstance(targets, list)
        or len(targets) != 1
        or not isinstance(targets[0], list)
        or len(targets[0]) != 2
        or type(targets[0][0]) is not int
        or targets[0][0] != 3
        or not isinstance(targets[0][1], str)
        or not 0 < len(targets[0][1]) <= 4096
    ):
        raise ValueError
    _text(targets[0][1])
    return KernelSample(
        text["stat"],
        text["status"],
        text["cgroup"],
        tuple(namespaces),
        ((3, targets[0][1]),),
        text["fdinfo"],
    )


def _decode(raw: bytes, pid: int, start: int, group: str) -> ProcessEvidence:
    try:
        value = json.loads(raw, object_pairs_hook=_unique)
        if (
            not isinstance(value, dict)
            or set(value) != {"version", "before", "after"}
            or type(value["version"]) is not int
            or value["version"] != 1
        ):
            raise ValueError
        before, after = _sample(value["before"]), _sample(value["after"])
        for item in (before, after):
            identity = _identity(item.stat)
            if (identity[0], identity[2]) != (pid, start) or item.cgroup != f"0::{group}\n":
                raise ValueError
        if _identity(before.stat) != _identity(after.stat) or before.namespaces != after.namespaces:
            raise ValueError
        return ProcessEvidence(before, after)
    except (ValueError, TypeError, KeyError, RecursionError, ProcessProofError):
        raise ProcessObservationError("invalid observation worker result") from None


def _collect(process: subprocess.Popen[bytes], deadline: float) -> bytes:
    if process.stdout is None:
        raise ProcessObservationError("missing observation worker channel")
    descriptor = process.stdout.fileno()
    os.set_blocking(descriptor, False)
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(descriptor, selectors.EVENT_READ)
        while True:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise ProcessObservationError("observation worker deadline exceeded")
            if not selector.select(remaining):
                continue
            try:
                chunk = os.read(descriptor, min(65536, _MAX_OUTPUT + 1 - len(output)))
            except BlockingIOError:
                continue
            if not chunk:
                return bytes(output)
            output.extend(chunk)
            if len(output) > _MAX_OUTPUT:
                raise ProcessObservationError("observation worker output exceeds bound")


def _cleanup(process: subprocess.Popen[bytes]) -> None:
    try:
        try:
            if process.poll() is None:
                process.kill()  # Only this Popen's own unreaped child, never the observed PID.
            process.wait(timeout=_CLEANUP_SECONDS)
        finally:
            if process.stdout is not None:
                process.stdout.close()
    except (OSError, subprocess.TimeoutExpired, KeyboardInterrupt, SystemExit):
        raise ObservationCleanupError(process) from None


def capture_with_worker(
    pid: int,
    *,
    expected_start_ticks: int,
    expected_cgroup: str,
    deadline: float,
) -> ProcessEvidence:
    """Capture through an owned worker with a parent-enforced execution budget.

    Not a realtime wall-clock guarantee: process creation, scheduling and kernel
    kill/reap latency are OS-dependent. Cleanup has a separate 250ms bound; a
    failure to confirm it raises ObservationCleanupError, never successful proof.
    """
    _validate_selection(
        pid,
        expected_start_ticks=expected_start_ticks,
        expected_cgroup=expected_cgroup,
        deadline=deadline,
    )
    # Defer ordinary Ctrl-C until the returned child handle is inside cleanup
    # ownership. The constructor also handles interruption after child creation.
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    process = None
    try:
        try:
            process = _spawn_worker(pid, expected_start_ticks, expected_cgroup, deadline)
        except OSError:
            raise ProcessObservationError("observation worker could not be started") from None
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        raw = _collect(process, deadline)
        if process.wait(timeout=max(0, deadline - monotonic())) != 0:
            raise ProcessObservationError("observation worker failed")
        result = _decode(raw, pid, expected_start_ticks, expected_cgroup)
        if monotonic() >= deadline:
            raise ProcessObservationError("observation worker deadline exceeded")
        return result
    except (OSError, subprocess.TimeoutExpired):
        raise ProcessObservationError("observation worker unavailable or timed out") from None
    finally:
        try:
            if process is not None:
                _cleanup(process)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def _main(argv: list[str]) -> int:
    if len(argv) != 4:
        return 2
    try:
        pid, start, group, deadline = int(argv[0]), int(argv[1]), argv[2], float(argv[3])
        _validate_selection(
            pid, expected_start_ticks=start, expected_cgroup=group, deadline=deadline
        )
        # An independent self-termination timer covers an ordinary parent crash;
        # it does not make uninterruptible kernel tasks synchronously killable.
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM, signal.SIGINT})
        signal.setitimer(signal.ITIMER_REAL, max(0.000001, deadline - monotonic()))
        evidence = capture_process_evidence(
            pid, expected_start_ticks=start, expected_cgroup=group, deadline=deadline
        )
        payload = json.dumps(
            {"version": 1, **asdict(evidence)},
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        ).encode()
        if len(payload) > _MAX_OUTPUT:
            return 2
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
        return 0
    except (ValueError, OSError, OverflowError):
        return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
