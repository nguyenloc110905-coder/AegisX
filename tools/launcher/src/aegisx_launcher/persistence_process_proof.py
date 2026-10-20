"""Independent process evidence validation; NOT complete sandbox acceptance."""

import os
import re
from dataclasses import dataclass

_BOUND = 65536
_STATUS_FIELDS = frozenset(
    {
        "Pid",
        "PPid",
        "Uid",
        "NSpid",
        "Threads",
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapBnd",
        "CapAmb",
        "NoNewPrivs",
        "Seccomp",
    }
)


class ProcessProofError(ValueError):
    """Missing, inconsistent or unsupported kernel evidence."""


@dataclass(frozen=True)
class KernelSample:
    stat: str
    status: str
    cgroup: str
    namespaces: tuple[tuple[str, str], ...]
    fd_targets: tuple[tuple[int, str], ...]
    fdinfo: str


@dataclass(frozen=True)
class ProcessEvidence:
    before: KernelSample
    after: KernelSample


@dataclass(frozen=True)
class ProcessBoundaryProof:
    """Partial result, intentionally not a full sandbox report/digest.

    This validates supplied observations, not their provenance. A future trusted
    collector must pin the owned unit/process incarnation and gather these from
    the kernel. Mount view, filter contents, binary identity and service lifetime
    are separate required proofs. No I/O or privileged action occurs here.
    """

    supervisor_pid: int
    supervisor_start_ticks: int
    scanner_pid: int
    scanner_start_ticks: int
    cgroup: str


@dataclass(frozen=True)
class _Checked:
    pid: int
    parent: int
    start: int
    namespaces: tuple[tuple[str, int], ...]
    inode: int
    mount_id: int


def _text(value: str) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= _BOUND or "\0" in value:
        raise ProcessProofError("missing or oversized process evidence")
    return value


def _decimal(value: str, *, positive: bool = True) -> int:
    if re.fullmatch(r"[0-9]{1,20}", value) is None:
        raise ProcessProofError("invalid kernel integer")
    result = int(value)
    if result >= 2**64 or (positive and result == 0):
        raise ProcessProofError("kernel integer outside bounds")
    return result


def _fields(raw: str, required: frozenset[str]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in _text(raw).splitlines():
        name, separator, value = line.partition(":")
        if separator and name in required:
            if name in fields:
                raise ProcessProofError("duplicate kernel field")
            fields[name] = value.strip()
    if fields.keys() != required:
        raise ProcessProofError("incomplete kernel fields")
    return fields


def _identity(raw: str) -> tuple[int, int, int]:
    # comm may contain spaces and ')'; fields after its FINAL ') ' are numeric.
    prefix, separator, tail = _text(raw).rpartition(") ")
    pid, opening, _name = prefix.partition(" (")
    parts = tail.split()
    if not separator or not opening or len(parts) < 20 or parts[0] not in set("RSDTtIW"):
        raise ProcessProofError("invalid or dead process identity")
    return _decimal(pid), _decimal(parts[1], positive=False), _decimal(parts[19])


def _namespaces(links: tuple[tuple[str, str], ...]) -> tuple[tuple[str, int], ...]:
    if len(links) != 4:
        raise ProcessProofError("incomplete namespace inventory")
    result: dict[str, int] = {}
    for name, link in links:
        if name not in {"user", "pid", "mnt", "net"} or name in result:
            raise ProcessProofError("invalid namespace inventory")
        match = re.fullmatch(re.escape(name) + r":\[([0-9]{1,20})\]", link)
        if match is None:
            raise ProcessProofError("invalid namespace identity")
        result[name] = _decimal(match[1])
    return tuple(sorted(result.items()))


def _sample(raw: KernelSample, *, scanner: bool, group: str) -> _Checked:
    pid, parent, start = _identity(raw.stat)
    status = _fields(raw.status, _STATUS_FIELDS)
    expected_caps = "0000000000000004" if scanner else "0000000000000000"
    if (
        _decimal(status["Pid"]) != pid
        or _decimal(status["PPid"], positive=False) != parent
        or status["Uid"].split() != ["0", "0", "0", "0"]
        or status["NSpid"].split() != ([str(pid), "1"] if scanner else [str(pid)])
        or status["Threads"] != "1"
    ):
        raise ProcessProofError("process identity or threading mismatch")
    for field in ("CapPrm", "CapEff", "CapBnd", "CapInh", "CapAmb"):
        expected = "0000000000000000" if field in {"CapInh", "CapAmb"} else expected_caps
        if status[field] != expected:
            raise ProcessProofError("process capability mismatch")
    if status["NoNewPrivs"] != "1" or status["Seccomp"] != "2":
        raise ProcessProofError("missing kernel confinement")
    if _text(raw.cgroup).splitlines() != [f"0::{group}"]:
        raise ProcessProofError("process does not belong to the owned cgroup")
    if len(raw.fd_targets) != 1 or raw.fd_targets[0][0] != 3:
        raise ProcessProofError("outside or missing descriptor")
    target = raw.fd_targets[0][1]
    info = _fields(raw.fdinfo, frozenset({"flags", "mnt_id", "ino"}))
    if re.fullmatch(r"[0-7]{1,16}", info["flags"]) is None:
        raise ProcessProofError("invalid descriptor flags")
    flags = int(info["flags"], 8)
    if not flags & os.O_CLOEXEC or flags & os.O_ACCMODE != os.O_RDWR or flags & os.O_PATH:
        raise ProcessProofError("unsafe descriptor mode")
    inode, mount_id = _decimal(info["ino"]), _decimal(info["mnt_id"])
    if scanner:
        match = re.fullmatch(r"socket:\[([0-9]{1,20})\]", target)
        if match is None or _decimal(match[1]) != inode:
            raise ProcessProofError("scanner descriptor is not its socket")
    elif target != "/run/aegisx-persistence/rate":
        raise ProcessProofError("supervisor retained an unexpected host descriptor")
    return _Checked(pid, parent, start, _namespaces(raw.namespaces), inode, mount_id)


def _stable(evidence: ProcessEvidence, *, scanner: bool, group: str) -> _Checked:
    before = _sample(evidence.before, scanner=scanner, group=group)
    after = _sample(evidence.after, scanner=scanner, group=group)
    if before != after:
        raise ProcessProofError("process identity or isolation changed during observation")
    return before


def validate_process_boundary(
    supervisor: ProcessEvidence,
    scanner: ProcessEvidence,
    *,
    host_namespaces: tuple[tuple[str, str], ...],
    expected_cgroup: str,
    admission_inode: int,
    admission_mount_id: int,
) -> ProcessBoundaryProof:
    """Validate only the post-handoff process boundary of a v2-cgroup host.

    Caller-provided strings or fixture results are not kernel attestation. Never
    pass this result to PersistenceInstaller as full installed sandbox proof.
    """
    if (
        not expected_cgroup.startswith("/system.slice/")
        or any(part in {"", ".", ".."} for part in expected_cgroup.split("/")[1:])
        or re.fullmatch(
            r"aegisx-persistence@[A-Za-z0-9_.:\\-]+\.service", expected_cgroup.rsplit("/", 1)[-1]
        )
        is None
        or len(expected_cgroup) > 4096
        or any(ord(char) < 32 or ord(char) > 126 for char in expected_cgroup)
    ):
        raise ProcessProofError("expected unit is not a fixed Persistence instance")
    if (
        type(admission_inode) is not int
        or type(admission_mount_id) is not int
        or not 0 < admission_inode < 2**64
        or not 0 < admission_mount_id < 2**64
    ):
        raise ProcessProofError("missing trusted admission identity")
    host = dict(_namespaces(host_namespaces))
    parent = _stable(supervisor, scanner=False, group=expected_cgroup)
    child = _stable(scanner, scanner=True, group=expected_cgroup)
    if parent.pid == child.pid or child.parent != parent.pid or parent.start > child.start:
        raise ProcessProofError("unrelated process incarnations")
    if (parent.inode, parent.mount_id) != (admission_inode, admission_mount_id):
        raise ProcessProofError("supervisor admission descriptor identity mismatch")
    parent_ns, child_ns = dict(parent.namespaces), dict(child.namespaces)
    if (
        parent_ns["user"] != host["user"]
        or child_ns["user"] != host["user"]
        or parent_ns["pid"] != host["pid"]
        or child_ns["pid"] == host["pid"]
        or any(
            parent_ns[name] != child_ns[name] or child_ns[name] == host[name]
            for name in ("mnt", "net")
        )
    ):
        raise ProcessProofError("namespace confinement does not match the approved profile")
    return ProcessBoundaryProof(parent.pid, parent.start, child.pid, child.start, expected_cgroup)
