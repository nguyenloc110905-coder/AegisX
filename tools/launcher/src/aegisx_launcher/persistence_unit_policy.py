"""Validate native policy evidence, not caller-supplied compatibility preferences."""

import hashlib
import os
import stat
from typing import cast

_OVERRIDE = "/usr/lib/systemd/system/service.d/10-timeout-abort.conf"
_DIGEST = "ae6b234f92bc22f1201a7572b59b454c9809f33c80d13f361b9674e1801acc37"


def _pin_override() -> int:
    descriptor = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        parts = _OVERRIDE.lstrip("/").split("/")
        for index, part in enumerate(parts):
            parent = os.fstat(descriptor)
            if parent.st_uid != 0 or parent.st_mode & 0o022:
                raise ValueError("unsafe unit override ancestor")
            flags = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW
            if index != len(parts) - 1:
                flags |= os.O_DIRECTORY
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _file_identity(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def validate_installed_overrides(paths: tuple[str, ...]) -> None:
    """Pre-start file guard; live effective policy still requires the native verifier."""
    if paths == ():
        return
    if paths != (_OVERRIDE,):
        raise ValueError("unsupported unit override")
    try:
        pin = _pin_override()
        try:
            before = os.fstat(pin)
            if (
                before.st_mode != stat.S_IFREG | 0o644
                or before.st_uid != 0
                or before.st_gid != 0
                or before.st_nlink != 1
                or not 0 < before.st_size <= 4096
            ):
                raise ValueError("unsafe unit override file")
            raw = os.open(f"/proc/self/fd/{pin}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(raw, "rb") as stream:
                content = stream.read(4097)
                if (
                    _file_identity(before) != _file_identity(os.fstat(stream.fileno()))
                    or hashlib.sha256(content).hexdigest() != _DIGEST
                ):
                    raise ValueError("changed unit override")
            current = _pin_override()
            try:
                if _file_identity(before) != _file_identity(os.fstat(current)):
                    raise ValueError("replaced unit override")
            finally:
                os.close(current)
        finally:
            os.close(pin)
    except OSError:
        raise ValueError("unit override is unavailable or unsafe") from None


def _object(value: object, keys: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError("invalid unit policy evidence")
    return cast(dict[str, object], value)


def validate_unit_policy(value: object, paths: object) -> str:
    policy = _object(value, {"id", "version", "drop_ins", "effective"})
    if type(policy["version"]) is not int or policy["version"] != 1:
        raise ValueError("unsupported unit policy version")
    if paths == []:
        name, stop = "systemd-strict-v1", "kill"
        if policy["drop_ins"] != []:
            raise ValueError("unexpected unit override")
    elif paths == [_OVERRIDE]:
        name, stop = "fedora-stop-abort-v1", "abort"
        rows = policy["drop_ins"]
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError("missing pinned unit override")
        row = _object(
            rows[0],
            {
                "path",
                "sha256",
                "dev",
                "inode",
                "mode",
                "uid",
                "gid",
                "nlink",
                "size",
                "mtime_ns",
                "ctime_ns",
            },
        )
        for key in {"dev", "inode", "mode", "uid", "gid", "nlink", "size", "mtime_ns", "ctime_ns"}:
            number = row[key]
            if type(number) is not int or not 0 <= number <= 2**64 - 1:
                raise ValueError("invalid pinned override identity")
        if (
            row["path"] != _OVERRIDE
            or row["sha256"] != _DIGEST
            or row["mode"] != stat.S_IFREG | 0o644
            or row["uid"] != 0
            or row["gid"] != 0
            or row["nlink"] != 1
            or row["inode"] == 0
            or not 0 < cast(int, row["size"]) <= 4096
        ):
            raise ValueError("untrusted unit override evidence")
    else:
        raise ValueError("unsupported unit override")
    if policy["id"] != name:
        raise ValueError("unit policy identity mismatch")
    expected: dict[str, object] = {
        "Type": "exec",
        "Restart": "no",
        "KillMode": "control-group",
        "SendSIGKILL": True,
        "KillSignal": 9,
        "FinalKillSignal": 9,
        "WatchdogSignal": 9,
        "TimeoutStartFailureMode": "kill",
        "TimeoutStopFailureMode": stop,
        "TimeoutStartUSec": 8000000,
        "RuntimeMaxUSec": 8000000,
        "TimeoutStopUSec": 1000,
        "TimeoutAbortUSec": 1000,
        "LimitCORE": 0,
        "LimitCORESoft": 0,
    }
    effective = _object(policy["effective"], set(expected))
    if any(
        type(effective[key]) is not type(want) or effective[key] != want
        for key, want in expected.items()
    ):
        raise ValueError("incompatible effective unit")
    return name
