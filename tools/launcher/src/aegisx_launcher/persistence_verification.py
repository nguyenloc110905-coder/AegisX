"""Ordinary-user acquisition coordination; acquisition is NOT full acceptance."""

import json
import os
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast
from uuid import UUID

from aegisx_launcher.persistence_installer import (
    PersistenceInstallError,
    _inspect_file,
    _trusted_host_path,
    inspect_runtime,
)
from aegisx_launcher.persistence_process_proof import (
    KernelSample,
    ProcessBoundaryProof,
    ProcessEvidence,
    ProcessProofError,
    validate_process_boundary,
)
from aegisx_launcher.persistence_transaction import _CommandCompletionUnknownError
from aegisx_launcher.persistence_unit_policy import validate_unit_policy

if TYPE_CHECKING:
    from aegisx_launcher.persistence_snapshot import ValidatedSession

_MAX_OUTPUT = 4 * 1024 * 1024
_SOURCES = {
    "etc/systemd/system": stat.S_IFDIR,
    "etc/crontab": stat.S_IFREG,
    "etc/cron.d": stat.S_IFDIR,
}
_DIRECTORIES = {
    ".",
    "etc",
    "etc/systemd",
    "proc",
    "proc/1",
    "proc/1/fd",
    "proc/sys",
    "proc/sys/kernel",
    "proc/sys/kernel/random",
}
_SPECIAL = {
    "proc/self": stat.S_IFLNK,
    "proc/1/status": stat.S_IFREG,
    "proc/1/fd/3": stat.S_IFLNK,
    "proc/sys/kernel/random/boot_id": stat.S_IFREG,
}
_EDGES = {*_SOURCES, "proc/1/status", "proc/1/fd"}
_ROW_KEYS = {
    "path",
    "device_major",
    "device_minor",
    "inode",
    "mode",
    "uid",
    "gid",
    "size",
    "mount_id",
    "readonly",
    "mount_flags",
    "filesystem_type",
}


class VerificationRejected(PersistenceInstallError):  # noqa: N818 - approved interface name
    """A completed check rejects evidence; no raw payload in diagnostics."""


class _InitializationRejected(VerificationRejected):
    """Reaped exit 2 before READY, with no collector connection opened."""


class VerificationCompletionUnknown(_CommandCompletionUnknownError):  # noqa: N818
    """Reuse the existing no-rollback contract for uncertain privileged work."""

    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        self.process = process  # Retain ownership; never infer descendant exit from sudo exit.
        super().__init__("privileged verification completion unknown; preserve recovery state")


@dataclass(frozen=True)
class ExpectedRelease:
    collector_sha256: str
    verifier_sha256: str
    boot_id: str
    started_ns: int


@dataclass(frozen=True)
class AcquisitionProof:
    """Partial validated observations, deliberately not an installer str digest."""

    processes: ProcessBoundaryProof
    unit: str
    invocation: bytes
    observed_ns: int
    unavailable_sources: tuple[str, ...]
    policy_id: str
    boot_id: str
    started_ns: int


def _reject() -> VerificationRejected:
    return VerificationRejected("invalid or incoherent native acquisition evidence")


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _reject()
        result[key] = value
    return result


def _json(raw: bytes, limit: int = _MAX_OUTPUT) -> object:
    if not raw or len(raw) > limit:
        raise _reject()
    try:
        return cast(
            object,
            json.loads(
                raw,
                object_pairs_hook=_unique,
                parse_constant=lambda _value: (_ for _ in ()).throw(_reject()),
            ),
        )
    except (ValueError, UnicodeError, RecursionError):
        raise _reject() from None


def _object(value: object, keys: set[str] | None = None) -> dict[str, object]:
    if not isinstance(value, dict) or (keys is not None and set(value) != keys):
        raise _reject()
    return cast(dict[str, object], value)


def _integer(value: object, maximum: int = 2**64 - 1, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise _reject()
    return value


def _text(value: object, maximum: int = 65536) -> str:
    if not isinstance(value, str) or not value or len(value.encode()) > maximum or "\0" in value:
        raise _reject()
    return value


def _pairs(value: object, *, descriptors: bool = False) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list) or len(value) != (1 if descriptors else 4):
        raise _reject()
    result = []
    for pair in value:
        if not isinstance(pair, list) or len(pair) != 2:
            raise _reject()
        name = str(_integer(pair[0], 3, 3)) if descriptors else _text(pair[0], 8)
        result.append((name, _text(pair[1], 4096)))
    return tuple(result)


def _sample(value: object) -> KernelSample:
    row = _object(value, {"stat", "status", "cgroup", "namespaces", "fd_targets", "fdinfo"})
    descriptors = _pairs(row["fd_targets"], descriptors=True)
    return KernelSample(
        _text(row["stat"]),
        _text(row["status"]),
        _text(row["cgroup"]),
        _pairs(row["namespaces"]),
        ((3, descriptors[0][1]),),
        _text(row["fdinfo"]),
    )


def _evidence(value: object) -> ProcessEvidence:
    row = _object(value, {"before", "after"})
    return ProcessEvidence(_sample(row["before"]), _sample(row["after"]))


def _row(value: object) -> dict[str, object]:
    row = _object(value, _ROW_KEYS)
    _text(row["path"], 4096)
    for key in _ROW_KEYS - {"path", "readonly", "filesystem_type"}:
        _integer(row[key], minimum=1 if key in {"inode", "mount_id"} else 0)
    _integer(row["mode"], 65535)
    _integer(row["uid"], 2**32 - 1)
    _integer(row["gid"], 2**32 - 1)
    _integer(row["filesystem_type"], 2**63 - 1, -(2**63))
    if type(row["readonly"]) is not bool:
        raise _reject()
    return row


def _inventory(value: object, *, sources: bool = False) -> dict[str, dict[str, object]]:
    if not isinstance(value, list) or not 0 < len(value) <= (3 if sources else 4128):
        raise _reject()
    if len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()) > 1024 * 1024:
        raise _reject()
    result = {}
    for item in value:
        raw = _object(item)
        if sources and set(raw) == {"path", "identity_unavailable"}:
            row = raw
            if row["identity_unavailable"] is not True:
                raise _reject()
        else:
            row = _row(raw)
        path = _text(row.get("path"), 4096)
        if path in result:
            raise _reject()
        result[path] = row
    if sources and set(result) != set(_SOURCES):
        raise _reject()
    return result


def _view(value: object, source_value: object, after_value: object) -> tuple[str, ...]:
    sources = _inventory(source_value, sources=True)
    if sources != _inventory(after_value, sources=True):
        raise _reject()
    rows = _inventory(value)
    if not _DIRECTORIES | set(_SPECIAL) | set(_SOURCES) <= set(rows):
        raise _reject()
    unavailable = []
    for path, row in rows.items():
        components = path.split("/")
        if path != "." and (
            any(part in {"", ".", ".."} for part in components)
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
        ):
            raise _reject()
        source = next(
            (root for root in _SOURCES if path == root or path.startswith(root + "/")), None
        )
        if source is None and path not in _DIRECTORIES | set(_SPECIAL):
            raise _reject()
        if source and path != source and len(path[len(source) + 1 :].split("/")) > 4:
            raise _reject()
        kind = stat.S_IFMT(_integer(row["mode"]))
        if (
            row["readonly"] is not True
            or _integer(row["mount_flags"]) & 15 != 15
            or kind not in {stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK}
        ):
            raise _reject()
        if path in _DIRECTORIES and kind != stat.S_IFDIR:
            raise _reject()
        if path in _SPECIAL and kind != _SPECIAL[path]:
            raise _reject()
        proc = path in {"proc/1/status", "proc/1/fd", "proc/1/fd/3"}
        if (proc and row["filesystem_type"] != 0x9FA0) or (
            not proc and source is None and row["filesystem_type"] != 0x01021994
        ):
            raise _reject()
        if path != ".":
            parent = path.rpartition("/")[0] or "."
            if parent not in rows or stat.S_IFMT(_integer(rows[parent]["mode"])) != stat.S_IFDIR:
                raise _reject()
            if row["mount_id"] != rows[parent]["mount_id"] and path not in _EDGES:
                raise _reject()
    for path, expected_kind in _SOURCES.items():
        before = sources[path]
        row = rows[path]
        if stat.S_IFMT(_integer(row["mode"])) != expected_kind:
            raise _reject()
        if "identity_unavailable" in before:
            unavailable.append(path)
            continue
        # A cloned mount has a new mount ID/flags; compare the actual source inode.
        for key in ("device_major", "device_minor", "inode", "mode", "uid", "gid", "size"):
            if row[key] != before[key]:
                raise _reject()
    return tuple(sorted(unavailable))


def decode_acquisition(raw: bytes, *, expected: ExpectedRelease, now_ns: int) -> AcquisitionProof:
    """Validate a supplied report, NOT its privileged provenance or full acceptance."""
    try:
        report = _object(
            _json(raw),
            {
                "version",
                "profile_version",
                "outcome",
                "acquisition_only",
                "boot_id",
                "started_boottime_ns",
                "observed_boottime_ns",
                "collector_sha256",
                "verifier_sha256",
                "selected",
                "supervisor",
                "scanner",
                "private_view",
                "scanner_mountinfo",
                "supervisor_mountinfo",
                "admission",
                "sources_before",
                "sources_after",
                "host_namespaces",
                "unit_policy",
            },
        )
        if (
            _integer(report["version"]) != 2
            or _integer(report["profile_version"]) != 2
            or report["outcome"] != "ACQUIRED"
            or report["acquisition_only"] is not True
        ):
            raise _reject()
        for key, digest in [
            ("collector_sha256", expected.collector_sha256),
            ("verifier_sha256", expected.verifier_sha256),
        ]:
            if re.fullmatch("[0-9a-f]{64}", digest) is None or report[key] != digest:
                raise _reject()
        boot = _text(report["boot_id"], 36)
        if str(UUID(boot)) != boot or boot != expected.boot_id:
            raise _reject()
        started = _integer(report["started_boottime_ns"])
        observed = _integer(report["observed_boottime_ns"])
        if not _integer(expected.started_ns) <= started <= observed <= _integer(now_ns):
            raise _reject()
        if now_ns - expected.started_ns >= 12_000_000_000:
            raise _reject()
        selected = _object(
            report["selected"],
            {"name", "fragment", "drop_ins", "main_pid", "invocation", "cgroup", "active"},
        )
        unit = _text(selected["name"], 255)
        group = _text(selected["cgroup"], 4096)
        if (
            re.fullmatch(r"aegisx-persistence@[A-Za-z0-9_.:\\-]+\.service", unit) is None
            or group.rsplit("/", 1)[-1] != unit
            or selected["fragment"] != "/etc/systemd/system/aegisx-persistence@.service"
            or selected["active"] not in {"active", "activating"}
        ):
            raise _reject()
        policy_id = validate_unit_policy(report["unit_policy"], selected["drop_ins"])
        invocation = selected["invocation"]
        if not isinstance(invocation, list) or len(invocation) != 16:
            raise _reject()
        identity = bytes(_integer(byte, 255) for byte in invocation)
        if not any(identity):
            raise _reject()
        admission = _row(report["admission"])
        if (
            admission["path"] != "run/aegisx-persistence/rate"
            or admission["uid"] != 0
            or admission["mode"] != stat.S_IFREG | 0o600
        ):
            raise _reject()
        proof = validate_process_boundary(
            _evidence(report["supervisor"]),
            _evidence(report["scanner"]),
            host_namespaces=_pairs(report["host_namespaces"]),
            expected_cgroup=group,
            admission_inode=_integer(admission["inode"], minimum=1),
            admission_mount_id=_integer(admission["mount_id"], minimum=1),
        )
        if proof.supervisor_pid != _integer(selected["main_pid"], 2**31 - 1, 1):
            raise _reject()
        for field in ["scanner_mountinfo", "supervisor_mountinfo"]:
            if report[field] is not None:
                _text(report[field], 1024 * 1024)
        unavailable = _view(
            report["private_view"], report["sources_before"], report["sources_after"]
        )
        return AcquisitionProof(
            proof, unit, identity, observed, unavailable, policy_id, boot, started
        )
    except (ValueError, TypeError, KeyError, OverflowError, ProcessProofError):
        raise _reject() from None


_NATIVE_COMMAND = (
    "/usr/bin/sudo",
    "-n",
    "--",
    "/usr/bin/env",
    "-i",
    "PATH=/usr/bin:/bin",
    "LC_ALL=C",
    "/usr/libexec/aegisx/aegisx-persistence-verify",
)
_SOCKET = Path("/run/aegisx-persistence/collector.sock")
_REQUEST = b'{"protocol_version":1,"operation":"snapshot"}'


@dataclass(frozen=True)
class AcquiredSession:
    """Native lifecycle plus RAW bounded response; not full acceptance or decoded snapshot."""

    proof: AcquisitionProof
    snapshot_payload: bytes
    received_ns: int


def _clock_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _remaining(deadline: int) -> float:
    remaining = (deadline - _clock_ns()) / 1_000_000_000
    if remaining <= 0:
        raise VerificationRejected("verification deadline exceeded")
    return remaining


def _wait_process(process: subprocess.Popen[bytes], deadline: int) -> int:
    """Reap only our wrapper, checking BOOTTIME across every short wait."""
    while True:
        try:
            result = process.wait(timeout=min(0.05, _remaining(deadline)))
        except subprocess.TimeoutExpired:
            continue
        _remaining(deadline)
        return result


def _wait(fd: int, event: int, deadline: int) -> None:
    with selectors.DefaultSelector() as selector:
        selector.register(fd, event)
        while not selector.select(min(_remaining(deadline), 0.1)):
            pass
    _remaining(deadline)


def _read(fd: int, size: int, deadline: int) -> bytes:
    payload = bytearray()
    while len(payload) < size:
        _wait(fd, selectors.EVENT_READ, deadline)
        try:
            chunk = os.read(fd, min(size - len(payload), 65536))
        except (BlockingIOError, InterruptedError):
            continue
        if not chunk:
            raise VerificationRejected("verification channel ended early")
        payload.extend(chunk)
    _remaining(deadline)
    return bytes(payload)


def _write(fd: int, raw: bytes, deadline: int) -> None:
    offset = 0
    while offset < len(raw):
        _wait(fd, selectors.EVENT_WRITE, deadline)
        try:
            count = os.write(fd, raw[offset : offset + 65536])
        except (BlockingIOError, InterruptedError):
            continue
        if count <= 0:
            raise VerificationRejected("verification channel write failed")
        offset += count
    _remaining(deadline)


class _Channel:
    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        if process.stdin is None or process.stdout is None:
            raise VerificationRejected("missing private verifier pipes")
        self.input = process.stdout.fileno()
        self.output = process.stdin.fileno()
        os.set_blocking(self.input, False)
        os.set_blocking(self.output, False)
        self.used = 0
        self.nonce: str | None = None

    def receive(self, phase: str, deadline: int) -> dict[str, object]:
        size = struct.unpack("!I", _read(self.input, 4, deadline))[0]
        self.used += size + 4
        if size == 0 or self.used > _MAX_OUTPUT:
            raise _reject()
        keys = {"version", "phase", "nonce"} | ({"evidence"} if phase == "OBSERVED" else set())
        value = _object(_json(_read(self.input, size, deadline)), keys)
        nonce = _text(value["nonce"], 32)
        if (
            _integer(value["version"]) != 1
            or value["phase"] != phase
            or re.fullmatch("[0-9a-f]{32}", nonce) is None
            or (self.nonce is not None and nonce != self.nonce)
        ):
            raise _reject()
        self.nonce = nonce
        return value

    def send(self, operation: str, deadline: int) -> None:
        payload = json.dumps(
            dict(version=1, operation=operation, nonce=self.nonce), separators=(",", ":")
        ).encode()
        _write(self.output, struct.pack("!I", len(payload)) + payload, deadline)

    def require_eof(self, deadline: int) -> None:
        while True:
            _wait(self.input, selectors.EVENT_READ, deadline)
            try:
                byte = os.read(self.input, 1)
            except (BlockingIOError, InterruptedError):
                continue
            if byte:
                raise _reject()
            return


def _coordinate(
    process: subprocess.Popen[bytes],
    connect: Callable[[], socket.socket],
    expected: ExpectedRelease,
) -> AcquiredSession:
    """Private seam for owned transports. This never signals sudo or a selected PID."""
    deadline = expected.started_ns + 12_000_000_000
    connection: socket.socket | None = None
    ready = False
    try:
        channel = _Channel(process)
        channel.receive("READY", deadline)
        ready = True
        connection_started = _clock_ns()
        connection = connect()  # Only after native baseline/nonce is ready.
        connection.setblocking(False)
        observation_deadline = min(deadline, connection_started + 2_000_000_000)
        channel.send("OBSERVE", observation_deadline)
        observed = channel.receive("OBSERVED", observation_deadline)
        proof = decode_acquisition(
            json.dumps(observed["evidence"]).encode(), expected=expected, now_ns=_clock_ns()
        )
        _remaining(observation_deadline)
        _write(
            connection.fileno(), struct.pack("!I", len(_REQUEST)) + _REQUEST, observation_deadline
        )
        scan_deadline = min(deadline, connection_started + 8_000_000_000)
        size = struct.unpack("!I", _read(connection.fileno(), 4, scan_deadline))[0]
        if not 0 < size <= _MAX_OUTPUT:
            raise _reject()
        raw = _read(connection.fileno(), size, scan_deadline)
        received_ns = _clock_ns()
        _json(raw)  # Reject duplicate keys/NaN/flood; domain decoding is a separate gate.
        connection.close()
        connection = None
        channel.send("FINISH", deadline)
        if process.stdin is None:
            raise _reject()
        process.stdin.close()  # Terminal EOF is part of the native v1 session contract.
        channel.receive("FINISHED", deadline)
        channel.require_eof(deadline)
        if _wait_process(process, deadline) != 0:
            raise _reject()
        _remaining(deadline)
        return AcquiredSession(proof, raw, received_ns)
    except BaseException as error:
        # Exit 2 before READY proves only pre-initialization refusal: no collector
        # connection was opened. Any later loss remains unknown, even if sudo exits.
        if not ready:
            try:
                if _wait_process(process, min(deadline, _clock_ns() + 250_000_000)) == 2:
                    raise _InitializationRejected(
                        "native verifier initialization refused"
                    ) from error
            except VerificationRejected:
                if process.returncode == 2:
                    raise _InitializationRejected(
                        "native verifier initialization refused"
                    ) from error
        raise VerificationCompletionUnknown(process) from error
    finally:
        if connection is not None:
            connection.close()
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()


def _check_peer(connection: socket.socket) -> None:
    _, uid, _ = struct.unpack(
        "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    if uid != 0:
        raise VerificationRejected("collector peer is not root")


def _connect_collector() -> socket.socket:
    for parent in reversed(_SOCKET.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise VerificationRejected("unsafe collector endpoint parent")
    info = _SOCKET.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid not in {0, os.getuid()}
        or info.st_mode & 0o077
    ):
        raise VerificationRejected("unsafe collector endpoint")
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.settimeout(0.25)
        connection.connect(str(_SOCKET))
        _check_peer(connection)
        return connection
    except BaseException:
        connection.close()
        raise


def _authenticate() -> None:
    # The terminal handles sudo authentication separately; private stdin is never a password pipe.
    sudo = _trusted_host_path(Path("/usr/bin/sudo"))
    result = subprocess.run(  # noqa: S603 - fixed root-controlled sudo, no shell
        (str(sudo), "-v"),
        cwd="/",
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        timeout=60,
        check=False,
    )
    if result.returncode != 0:
        raise VerificationRejected("sudo authentication refused")


class _OwnedNative(subprocess.Popen[bytes]):
    def __init__(self) -> None:
        try:
            super().__init__(
                _NATIVE_COMMAND,
                cwd="/",
                close_fds=True,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except BaseException as error:
            if getattr(self, "pid", None) is not None:
                raise VerificationCompletionUnknown(self) from error
            raise


class InstalledVerifier:
    def acquire_snapshot(self, root: Path, *, confirmed: bool = False) -> "ValidatedSession":
        """Domain-validated acquisition, still NOT complete installer acceptance."""
        from aegisx_launcher.persistence_snapshot import check_decoder, validate_acquired_snapshot

        if confirmed is not True:
            raise VerificationRejected("explicit native verification consent required")
        check_decoder(root)  # Load module/dependencies before sudo/collector startup.
        acquired = self.acquire(confirmed=confirmed)
        return validate_acquired_snapshot(root, acquired)

    def acquire(self, *, confirmed: bool = False) -> AcquiredSession:
        """Explicit opt-in only. Does not install files or certify full acceptance."""
        if confirmed is not True:
            raise VerificationRejected("explicit native verification consent required")
        if os.getuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
            raise VerificationRejected("coordinator requires an ordinary invoking user")
        digests = []
        for filename in ("aegisx-persistence-helper", "aegisx-persistence-verify"):
            path = Path("/usr/libexec/aegisx") / filename
            if _trusted_host_path(path) != path or path.lstat().st_nlink != 1:
                raise VerificationRejected("unsafe installed native artifact")
            artifact = _inspect_file(path, owner=0, executable=True)
            inspect_runtime(artifact)
            digests.append(artifact.sha256)
        _trusted_host_path(Path("/usr/bin/env"))
        _authenticate()
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if str(UUID(boot)) != boot:
            raise VerificationRejected("invalid host boot identity")
        expected = ExpectedRelease(digests[0], digests[1], boot, _clock_ns())
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
        process: subprocess.Popen[bytes] | None = None
        try:
            try:
                process = _OwnedNative()
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
                return _coordinate(process, _connect_collector, expected)
            except VerificationCompletionUnknown as error:
                # Constructor interruption may own a child before assignment.
                process = error.process
                raise
            finally:
                try:
                    if process is not None:
                        for stream in (process.stdin, process.stdout):
                            if stream is not None:
                                stream.close()
                finally:
                    # Pending SIGINT/restore failure must stay INSIDE the outer
                    # recovery boundary, never overwrite its recovery marker.
                    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        except _InitializationRejected:
            raise
        except BaseException as error:
            if process is not None:
                raise VerificationCompletionUnknown(process) from error
            raise
