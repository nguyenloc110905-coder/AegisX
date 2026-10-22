"""Unprivileged preparation for the separately consented persistence installer.

No sudo, service mutation or execution of the inspected artifact occurs here.
This module is a preparation boundary, not an installer readiness certificate.
"""

import errno
import hashlib
import os
import re
import selectors
import stat
import subprocess
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

_MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
_MAX_METADATA_BYTES = 1024 * 1024
_INTERPRETER = "/lib64/ld-linux-x86-64.so.2"


class PersistenceInstallError(RuntimeError):
    """Preparation failed; no privileged operation is permitted."""


@dataclass(frozen=True)
class ArtifactInspection:
    sha256: str
    interpreter: str | None
    needed: tuple[str, ...]


@dataclass(frozen=True)
class RuntimeDependency:
    path: Path
    sha256: str


def inspect_runtime(artifact: ArtifactInspection) -> tuple[RuntimeDependency, ...]:
    try:
        cache = _trusted_host_path(Path("/etc/ld.so.cache"))
        before = _identity(cache.stat())
        try:
            preload = Path("/etc/ld.so.preload")
            preload.lstat()
        except FileNotFoundError:
            pass
        else:
            if _trusted_host_path(preload).stat().st_size != 0:
                raise PersistenceInstallError("global loader preload is unsupported")
        listing = _tool_output(Path("/usr/sbin/ldconfig"), ("-p", "-C", str(cache)))
        candidates: dict[str, list[Path]] = {}
        for line in listing.splitlines():
            match = re.fullmatch(r"\s*([^\s/]+) \([^)]*x86-64[^)]*\) => (/[^\n]+)", line)
            if match:
                candidates.setdefault(match[1], []).append(Path(match[2]))
        pending = deque(artifact.needed)
        if artifact.interpreter != _INTERPRETER:
            raise PersistenceInstallError("unexpected runtime interpreter")
        paths = deque([Path(_INTERPRETER)])
        inspected: dict[Path, str] = {}
        names: set[str] = set()
        while pending or paths:
            if pending:
                name = pending.popleft()
                if name in names:
                    continue
                if not re.fullmatch(r"[A-Za-z0-9_+.-]{1,128}", name) or name not in candidates:
                    raise PersistenceInstallError("runtime dependency is unresolved")
                names.add(name)
                # Validate all cache variants, including hardware-capability
                # variants: the actual loader may select any of these entries.
                paths.extend(candidates[name])
                if len(names) > 32:
                    raise PersistenceInstallError("too many runtime dependencies")
            if not paths:
                continue
            path = _trusted_host_path(paths.popleft())
            if path in inspected:
                continue
            if len(inspected) >= 64:
                raise PersistenceInstallError("too many runtime dependency variants")
            metadata = _inspect_file(path, owner=0, executable=False)
            inspected[path] = metadata.sha256
            pending.extend(metadata.needed)
        if _identity(cache.stat()) != before:
            raise PersistenceInstallError("loader cache changed during inspection")
        return tuple(RuntimeDependency(path, digest) for path, digest in sorted(inspected.items()))
    except OSError as error:
        raise PersistenceInstallError("runtime dependencies could not be verified") from error


def inspect_artifact(path: Path) -> ArtifactInspection:
    return _inspect_file(path, owner=os.getuid(), executable=True)


def _inspect_file(path: Path, *, owner: int, executable: bool) -> ArtifactInspection:
    if not path.is_absolute():
        raise PersistenceInstallError("artifact path must be absolute")
    pin = -1
    try:
        pin = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
        pinned = os.fstat(pin)
        if (
            not stat.S_ISREG(pinned.st_mode)
            or pinned.st_uid != owner
            or pinned.st_mode & 0o6022
            or (executable and not pinned.st_mode & 0o100)
            or not 0 < pinned.st_size <= _MAX_ARTIFACT_BYTES
        ):
            raise PersistenceInstallError("artifact ownership, type, mode or size is unsafe")
        # Reopen only the validated pinned regular inode. Never issue a readable
        # open against a caller-selected FIFO/device, even during substitution.
        descriptor = os.open(
            f"/proc/self/fd/{pin}",
            os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK,
        )
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if _identity(before) != _identity(pinned):
                raise PersistenceInstallError("artifact changed before readable open")
            try:
                os.getxattr(stream.fileno(), "security.capability")
            except OSError as error:
                if error.errno not in {errno.ENODATA, errno.ENOTSUP}:
                    raise
            else:
                raise PersistenceInstallError("artifact must not carry file capabilities")
            if stream.read(4) != b"\x7fELF":
                raise PersistenceInstallError("artifact must be a native ELF executable")
            stream.seek(0)
            digest = hashlib.sha256()
            remaining = _MAX_ARTIFACT_BYTES + 1
            while chunk := stream.read(min(65536, remaining)):
                remaining -= len(chunk)
                if remaining <= 0:
                    raise PersistenceInstallError("artifact exceeds size bound")
                digest.update(chunk)
            stream.seek(0)
            interpreter, needed = _parse_metadata(
                _read_metadata(stream.fileno()),
                executable=executable,
            )
            after = os.fstat(stream.fileno())
            current = path.lstat()
            if _identity(before) != _identity(after) or _identity(after) != _identity(current):
                raise PersistenceInstallError("artifact changed during inspection")
            return ArtifactInspection(digest.hexdigest(), interpreter, needed)
    except OSError as error:
        raise PersistenceInstallError("artifact could not be safely inspected") from error
    finally:
        if pin >= 0:
            os.close(pin)


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _trusted_host_path(path: Path) -> Path:
    # Root-controlled distro symlinks (/lib64 -> /usr/lib64) are allowed, but
    # both their lexical ancestors and resolved targets must be trusted.
    if not path.is_absolute():
        raise PersistenceInstallError("runtime dependency path must be absolute")
    current = Path("/")
    root_info = current.stat()
    if root_info.st_uid != 0 or root_info.st_mode & 0o022:
        raise PersistenceInstallError("runtime root directory is not trusted")
    pending = deque(path.parts[1:])
    hops = 0
    while pending:
        part = pending.popleft()
        if part == "..":
            current = current.parent
            continue
        if part == ".":
            continue
        candidate = current / part
        info = candidate.lstat()
        if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
            raise PersistenceInstallError("runtime dependency path is not root controlled")
        if stat.S_ISLNK(info.st_mode):
            hops += 1
            if hops > 40:
                raise PersistenceInstallError("too many runtime dependency symlinks")
            target = Path(os.readlink(candidate))
            if target.is_absolute():
                current = Path("/")
                pending.extendleft(reversed(target.parts[1:]))
            else:
                pending.extendleft(reversed(target.parts))
        else:
            if pending and not stat.S_ISDIR(info.st_mode):
                raise PersistenceInstallError("runtime ancestor is not a directory")
            current = candidate
    if not current.is_file():
        raise PersistenceInstallError("runtime dependency must be a regular file")
    return current


def _read_metadata(descriptor: int) -> str:
    return _tool_output(
        Path("/usr/bin/readelf"),
        (
            "--wide",
            "--file-header",
            "--program-headers",
            "--dynamic",
            f"/proc/self/fd/{descriptor}",
        ),
        (descriptor,),
    )


def _tool_output(tool: Path, arguments: tuple[str, ...], descriptors: tuple[int, ...] = ()) -> str:
    tool = _trusted_host_path(tool)
    # Parse metadata with a distro tool as the ordinary caller. Never use ldd,
    # loader --list, LD_TRACE_LOADED_OBJECTS, or execute an artifact self-test.
    with subprocess.Popen(  # noqa: S603
        (str(tool), *arguments),
        pass_fds=descriptors,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd="/",
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    ) as child:
        if child.stdout is None:
            raise PersistenceInstallError("metadata output pipe is unavailable")
        deadline = time.monotonic() + 5
        output = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise PersistenceInstallError("ELF metadata inspection timed out")
                    chunk = os.read(child.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > _MAX_METADATA_BYTES:
                        raise PersistenceInstallError("ELF metadata exceeds bound")
            if child.wait(timeout=max(0.001, deadline - time.monotonic())) != 0:
                raise PersistenceInstallError("invalid ELF metadata")
        except (OSError, subprocess.TimeoutExpired) as error:
            raise PersistenceInstallError("ELF metadata inspection failed") from error
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    try:
        return output.decode("utf-8")
    except UnicodeDecodeError as error:
        raise PersistenceInstallError("invalid ELF metadata encoding") from error


def _parse_metadata(
    metadata: str,
    *,
    executable: bool = True,
) -> tuple[str | None, tuple[str, ...]]:
    if any((ord(char) < 32 and char not in "\n\t") or ord(char) == 127 for char in metadata):
        raise PersistenceInstallError("control bytes in ELF metadata")
    header = metadata.split("\nProgram Headers:", 1)[0]
    if (
        not re.search(r"Class:\s+ELF64\s*$", header, re.MULTILINE)
        or not re.search(r"Data:\s+2's complement, little endian\s*$", header, re.MULTILINE)
        or not re.search(r"Machine:\s+Advanced Micro Devices X86-64\s*$", header, re.MULTILINE)
        or not re.search(r"Type:\s+(?:DYN|EXEC)\s", header)
    ):
        raise PersistenceInstallError("only native x86_64 ELF executables are supported")
    if re.search(r"\((?:RPATH|RUNPATH|AUDIT|DEPAUDIT|FILTER|AUXILIARY|TEXTREL|CONFIG)\)", metadata):
        raise PersistenceInstallError("custom loader paths/hooks or text relocations are forbidden")
    interpreters = re.findall(
        r"^[ \t]*\[Requesting program interpreter: ([^\]\n]+)\][ \t]*$",
        metadata,
        re.MULTILINE,
    )
    if len(interpreters) != metadata.count("Requesting program interpreter:"):
        raise PersistenceInstallError("malformed ELF interpreter metadata")
    if interpreters != [_INTERPRETER] and (executable or interpreters):
        raise PersistenceInstallError("unexpected ELF interpreter")
    needed = re.findall(
        r"^[ \t]*0x[0-9a-fA-F]+[ \t]+\(NEEDED\)[ \t]+Shared library: "
        r"\[([^\]\n]+)\][ \t]*$",
        metadata,
        re.MULTILINE,
    )
    if len(needed) != metadata.count("(NEEDED)"):
        raise PersistenceInstallError("malformed ELF dependency metadata")
    if (executable and not needed) or len(needed) > 32 or len(set(needed)) != len(needed):
        raise PersistenceInstallError("invalid ELF dependency list")
    if any(not re.fullmatch(r"[A-Za-z0-9_+.-]{1,128}", name) for name in needed):
        raise PersistenceInstallError("dependency names must not contain paths or control bytes")
    return interpreters[0] if interpreters else None, tuple(needed)


def render_units(authorized_uid: int) -> dict[str, str]:
    if type(authorized_uid) is not int or not 0 < authorized_uid < 2**32 - 1:
        raise PersistenceInstallError("authorized UID must be an explicit nonroot identity")
    return {
        "aegisx-persistence.socket": f"""[Unit]
Description=AegisX fixed read-only persistence collector socket

[Socket]
ListenStream=/run/aegisx-persistence/collector.sock
SocketUser={authorized_uid}
SocketGroup=root
SocketMode=0600
DirectoryMode=0755
Accept=yes
MaxConnections=1
FileDescriptorName=persistence
RemoveOnStop=yes
TriggerLimitIntervalSec=30s
TriggerLimitBurst=4

[Install]
WantedBy=sockets.target
""",
        "aegisx-persistence@.service": """[Unit]
Description=AegisX isolated one-request persistence collector

[Service]
Type=exec
User=root
Group=root
ExecStart=/usr/libexec/aegisx/aegisx-persistence-helper
WorkingDirectory=/
StandardInput=null
StandardOutput=null
StandardError=journal
Environment=PATH=/usr/bin:/bin LANG=C LC_ALL=C TZ=UTC
UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG LD_DEBUG_OUTPUT LD_PROFILE
UnsetEnvironment=LD_ORIGIN_PATH LD_ASSUME_KERNEL LD_BIND_NOT LD_DYNAMIC_WEAK LD_SHOW_AUXV
UnsetEnvironment=LD_USE_LOAD_BIAS LD_PREFER_MAP_32BIT_EXEC GLIBC_TUNABLES GCONV_PATH LOCPATH
UnsetEnvironment=MALLOC_TRACE
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_ADMIN CAP_SYS_CHROOT CAP_SETPCAP
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/run/aegisx-persistence/rate
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
PrivateMounts=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=mnt pid net
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LimitCORE=0
MemoryMax=128M
TasksMax=2
TimeoutStartSec=8s
RuntimeMaxSec=8s
TimeoutStopSec=1ms
TimeoutAbortSec=1ms
TimeoutStartFailureMode=kill
TimeoutStopFailureMode=kill
KillMode=control-group
KillSignal=SIGKILL
FinalKillSignal=SIGKILL
WatchdogSignal=SIGKILL
SendSIGKILL=yes
Restart=no
""",
    }
