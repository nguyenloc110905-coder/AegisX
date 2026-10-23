"""Bind a completed acquisition to the existing ordinary-user agent decoder."""

import hashlib
import json
import os
import selectors
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from aegisx_launcher.persistence_verification import (
    AcquiredSession,
    VerificationRejected,
    _clock_ns,
    _integer,
    _json,
    _object,
    _text,
    _wait,
    _wait_process,
    _write,
)

_TIMEOUT_NS = 10_000_000_000
_SCOPES = {"systemd_system", "cron_system_file", "cron_system_directory"}
_FAILURES = {
    "MISSING_ROOT",
    "UNREADABLE",
    "UNSAFE_ENTRY",
    "SCAN_RACE",
    "LIMIT_EXCEEDED",
    "SCAN_TIMEOUT",
    "INVALID_ENCODING",
    "INTERNAL_ERROR",
}


@dataclass(frozen=True)
class SnapshotProof:
    sha256: str
    boot_id: str
    session_id: str
    scan_id: str
    started_ns: int
    ended_ns: int
    complete_scopes: tuple[str, ...]
    incomplete_scopes: tuple[tuple[str, str], ...]
    entry_count: int


@dataclass(frozen=True)
class ValidatedSession:
    """Partial evidence. Deliberately has no installer report_sha256/PASS."""

    acquired: AcquiredSession
    snapshot: SnapshotProof


def decoder_command(root: Path) -> tuple[str, ...]:
    executable = root / "apps/agent/.venv/bin/python"
    if not root.is_absolute() or not executable.is_file() or not os.access(executable, os.X_OK):
        raise VerificationRejected("prepare agent environment before snapshot verification")
    # Keep lexical venv path: resolving its interpreter symlink loses venv isolation.
    return (str(executable), "-I", "-B", "-m", "aegisx_agent.persistence.acceptance")


def _summary(raw: bytes, acquired: AcquiredSession) -> SnapshotProof:
    value = _object(
        _json(raw, 4096),
        {
            "version",
            "outcome",
            "snapshot_sha256",
            "boot_id",
            "session_id",
            "scan_id",
            "started_ns",
            "ended_ns",
            "complete_scopes",
            "incomplete_scopes",
            "entry_count",
        },
    )
    if (
        _integer(value["version"]) != 1
        or value["outcome"] != "SNAPSHOT_VALIDATED"
        or value["snapshot_sha256"] != hashlib.sha256(acquired.snapshot_payload).hexdigest()
        or value["boot_id"] != acquired.proof.boot_id
    ):
        raise VerificationRejected("snapshot summary does not match acquisition")
    session = _text(value["session_id"], 36)
    scan = _text(value["scan_id"], 36)
    if str(UUID(session)) != session or str(UUID(scan)) != scan:
        raise VerificationRejected("invalid snapshot identity")
    started, ended = _integer(value["started_ns"]), _integer(value["ended_ns"])
    if (
        not acquired.proof.started_ns
        <= started
        <= acquired.proof.observed_ns
        <= ended
        <= acquired.received_ns
    ):
        raise VerificationRejected("snapshot interval does not match acquisition")
    complete = value["complete_scopes"]
    incomplete = _object(value["incomplete_scopes"])
    if (
        not isinstance(complete, list)
        or any(not isinstance(s, str) for s in complete)
        or len(complete) != len(set(complete))
        or set(complete) & set(incomplete)
        or set(complete) | set(incomplete) != _SCOPES
        or any(category not in _FAILURES for category in incomplete.values())
    ):
        raise VerificationRejected("invalid snapshot completeness summary")
    return SnapshotProof(
        str(value["snapshot_sha256"]),
        str(value["boot_id"]),
        session,
        scan,
        started,
        ended,
        tuple(sorted(complete)),
        tuple(sorted((scope, str(reason)) for scope, reason in incomplete.items())),
        _integer(value["entry_count"], 4096),
    )


def check_decoder(root: Path) -> None:
    """Load the actual decoder and dependencies before privileged acquisition."""
    raw = _exchange_decoder(root, b"", check=True)
    value = _object(_json(raw, 4096), {"version", "outcome"})
    if _integer(value["version"]) != 1 or value["outcome"] != "DECODER_READY":
        raise VerificationRejected("snapshot decoder readiness refused")


def validate_acquired_snapshot(root: Path, acquired: AcquiredSession) -> ValidatedSession:
    if not 0 < len(acquired.snapshot_payload) <= 4 * 1024 * 1024:
        raise VerificationRejected("snapshot response exceeds limit")
    expected = json.dumps(
        dict(
            version=1,
            boot_id=acquired.proof.boot_id,
            started_ns=acquired.proof.started_ns,
            observed_ns=acquired.proof.observed_ns,
            received_ns=acquired.received_ns,
            unavailable_sources=acquired.proof.unavailable_sources,
        ),
        separators=(",", ":"),
    ).encode()
    raw = _exchange_decoder(
        root, struct.pack("!I", len(expected)) + expected + acquired.snapshot_payload
    )
    return ValidatedSession(acquired, _summary(raw, acquired))


def _exchange_decoder(root: Path, request: bytes, *, check: bool = False) -> bytes:
    if os.getuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        raise VerificationRejected("snapshot decoder requires an ordinary invoking user")
    deadline = _clock_ns() + _TIMEOUT_NS
    process = subprocess.Popen(  # noqa: S603 - fixed unprivileged module, no shell or sudo
        decoder_command(root) + (("--check",) if check else ()),
        cwd="/",
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        if process.stdin is None or process.stdout is None:
            raise VerificationRejected("missing snapshot decoder pipes")
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(process.stdout.fileno(), False)
        _write(
            process.stdin.fileno(),
            request,
            deadline,
        )
        process.stdin.close()
        result = bytearray()
        while True:
            _wait(process.stdout.fileno(), selectors.EVENT_READ, deadline)
            try:
                chunk = os.read(process.stdout.fileno(), 4097 - len(result))
            except (InterruptedError, BlockingIOError):
                continue
            if not chunk:
                break
            result.extend(chunk)
            if len(result) > 4096:
                raise VerificationRejected("snapshot decoder output exceeds bound")
        if _wait_process(process, deadline) != 0:
            raise VerificationRejected("snapshot domain validation refused")
        return bytes(result)
    except (OSError, ValueError):
        raise VerificationRejected("snapshot domain validation failed") from None
    finally:
        # Only this owned, ordinary-user decoder is killed; never sudo or the collector.
        try:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=1)
        finally:
            for stream in (process.stdin, process.stdout):
                if stream is not None:
                    stream.close()
