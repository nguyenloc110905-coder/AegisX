"""Fixed-path privileged lifecycle. Not exposed until installed proof is wired."""

import errno
import hashlib
import json
import os
import stat
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import NotRequired, TypedDict, cast
from uuid import uuid4

from aegisx_launcher.commands import CommandRunner
from aegisx_launcher.persistence_installer import (
    PersistenceInstallError,
    RuntimeDependency,
    _identity,
    _inspect_file,
    _trusted_host_path,
    inspect_artifact,
    inspect_runtime,
    render_units,
)
from aegisx_launcher.persistence_unit_policy import validate_installed_overrides

_SOCKET = "aegisx-persistence.socket"
_SERVICE = "aegisx-persistence@.service"
_INSTANCES = "aegisx-persistence@*.service"
_MAX_RECEIPT = 65536


class Receipt(TypedDict):
    version: int
    authorized_uid: int
    transaction_id: str
    consented_at: str
    files: dict[str, str]
    runtime: list[dict[str, str]]
    sandbox_report_sha256: str
    verification_profile_version: NotRequired[int]


def _digest(value: object) -> bool:
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _read_bytes(path: Path, owner: int, maximum: int = 64 * 1024 * 1024) -> bytes:
    pin = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(pin)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != owner or before.st_size > maximum:
            raise PersistenceInstallError("unsafe file read during transaction")
        raw = os.open(f"/proc/self/fd/{pin}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(raw, "rb") as stream:
            result = stream.read(maximum + 1)
            if (
                len(result) > maximum
                or _identity(before) != _identity(os.fstat(stream.fileno()))
                or _identity(before) != _identity(path.lstat())
            ):
                raise PersistenceInstallError("file changed during transaction read")
        return result
    finally:
        os.close(pin)


class PersistenceRecoveryError(PersistenceInstallError):
    """Owned files/lock remain; operator recovery is required."""


class _CommandCompletionUnknownError(PersistenceRecoveryError):
    """A privileged descendant may still be running; do not race its writes."""


@dataclass(frozen=True)
class PersistenceLayout:
    source: Path
    receipt: Path
    prefix: Path = Path("/")

    @property
    def verifier_source(self) -> Path:
        return self.source.with_name("aegisx-persistence-verify")

    @property
    def files(self) -> dict[str, tuple[Path, int]]:
        return {
            "helper": (self.prefix / "usr/libexec/aegisx/aegisx-persistence-helper", 0o755),
            "verifier": (self.prefix / "usr/libexec/aegisx/aegisx-persistence-verify", 0o755),
            "policy": (self.prefix / "etc/aegisx/persistence-collector.json", 0o644),
            "socket": (self.prefix / "etc/systemd/system/aegisx-persistence.socket", 0o644),
            "service": (self.prefix / "etc/systemd/system/aegisx-persistence@.service", 0o644),
            "tmpfiles": (self.prefix / "etc/tmpfiles.d/aegisx-persistence.conf", 0o644),
        }

    @property
    def lock(self) -> Path:
        return self.prefix / "usr/libexec/aegisx/.persistence-install-lock"

    @property
    def rate(self) -> Path:
        return self.prefix / "run/aegisx-persistence/rate"


@dataclass(frozen=True)
class TransactionResult:
    changed: bool
    recovery_required: bool = False


class PersistenceInstaller:
    def __init__(
        self,
        layout: PersistenceLayout,
        *,
        runner: CommandRunner | None = None,
        elevated_prefix: tuple[str, ...] = (
            "/usr/bin/sudo",
            "--",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "LC_ALL=C",
        ),
    ) -> None:
        self.layout = layout
        self._runner = runner or CommandRunner()
        self._elevated_prefix = elevated_prefix
        self._owner = 0 if elevated_prefix else os.getuid()
        if not layout.prefix.is_absolute() or ".." in layout.prefix.parts:
            raise PersistenceInstallError("installation prefix must be absolute")
        if not elevated_prefix and layout.prefix == Path("/"):
            raise PersistenceInstallError("unprivileged fixture mode requires an isolated prefix")

    def _op(self, program: str, *args: str, allowed: tuple[int, ...] = (0,)) -> str:
        executable = str(_trusted_host_path(Path("/usr/bin") / program))
        try:
            result = self._runner.run(
                (*self._elevated_prefix, executable, *args),
                cwd=Path("/"),
                timeout=30,
            )
        except (KeyboardInterrupt, SystemExit) as error:
            raise _CommandCompletionUnknownError(
                "privileged command completion is uncertain; inspect before recovery"
            ) from error
        if result.returncode == 124:
            raise _CommandCompletionUnknownError(
                "privileged command completion is uncertain; inspect before recovery"
            )
        if result.returncode not in allowed:
            raise PersistenceInstallError(f"{program} failed (exit {result.returncode})")
        return result.stdout.strip()

    def _parents(self, path: Path) -> None:
        if (
            not path.is_absolute()
            or ".." in path.parts
            or not path.is_relative_to(self.layout.prefix)
        ):
            raise PersistenceInstallError("path escapes the installation prefix")
        for parent in (*reversed(path.parents),):
            if not parent.is_relative_to(self.layout.prefix):
                continue
            try:
                info = parent.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != self._owner or info.st_mode & 0o022:
                raise PersistenceInstallError("installation ancestor is unsafe")

    def _file(self, path: Path, mode: int | None) -> bool:
        self._parents(path)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return False
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != self._owner
            or info.st_nlink != 1
            or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
            or (mode is None and info.st_mode & 0o6022)
        ):
            raise PersistenceInstallError("installed file type, owner, links or mode is unsafe")
        try:
            os.getxattr(path, "security.capability", follow_symlinks=False)
        except OSError as error:
            if error.errno not in {errno.ENODATA, errno.ENOTSUP}:
                raise
        else:
            raise PersistenceInstallError("installed files must not carry capabilities")
        return True

    def _hash(self, path: Path, mode: int) -> str:
        if not self._file(path, mode):
            raise PersistenceInstallError("managed file is missing")
        return hashlib.sha256(_read_bytes(path, self._owner)).hexdigest()

    def _preflight(self) -> None:
        self._boot_link()
        for path, mode in self.layout.files.values():
            self._file(path, mode)
            for suffix in (".installing", ".previous"):
                try:
                    path.with_name(path.name + suffix).lstat()
                except FileNotFoundError:
                    continue
                raise PersistenceRecoveryError("previous transaction files require recovery")
        self._parents(self.layout.lock)
        try:
            self.layout.lock.lstat()
        except FileNotFoundError:
            pass
        else:
            raise PersistenceRecoveryError("installation lock already exists; inspect before retry")
        self._validate_rate()
        for tool in (
            "mkdir",
            "install",
            "mv",
            "rm",
            "rmdir",
            "sync",
            "systemctl",
            "systemd-tmpfiles",
        ):
            _trusted_host_path(Path("/usr/bin") / tool)
        if self._elevated_prefix:
            # Neither executable resolution nor privileged tool startup uses PATH.
            for tool_path in ("/usr/bin/sudo", "/usr/bin/env"):
                _trusted_host_path(Path(tool_path))

    def _boot_link(self) -> None:
        socket = self.layout.files["socket"][0]
        link = socket.parent / "sockets.target.wants" / _SOCKET
        self._parents(link)
        try:
            info = link.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISLNK(info.st_mode) or info.st_uid != self._owner:
            raise PersistenceInstallError("systemd boot link is not an owned symlink")
        target = Path(os.path.normpath(link.parent / link.readlink()))
        if target != socket or not self._file(socket, 0o644):
            raise PersistenceInstallError("systemd boot link does not name the managed socket")

    def _validate_rate(self, *, required: bool = False) -> None:
        exists = self._file(self.layout.rate, 0o600)
        if required and not exists:
            raise PersistenceInstallError("admission record was not provisioned")
        if exists and self.layout.rate.stat().st_size not in {0, 64}:
            raise PersistenceInstallError("admission record requires controlled repair")

    def _directory(self, path: Path) -> None:
        self._parents(path / ".validation")
        if path.exists():
            return
        missing = [
            parent
            for parent in (*reversed(path.parents), path)
            if parent.is_relative_to(self.layout.prefix) and not parent.exists()
        ]
        for parent in missing:
            self._op("mkdir", "--mode=0755", "--", str(parent))
        self._parents(path / ".validation")

    def _state_directory(self, *, create: bool = True) -> bool:
        parent = self.layout.receipt.parent
        if not parent.is_absolute() or ".." in parent.parts:
            raise PersistenceInstallError("consent directory must be absolute")
        for directory in (*reversed(parent.parents), parent):
            try:
                info = directory.lstat()
            except FileNotFoundError:
                if not create:
                    return False
                directory.mkdir(mode=0o700)
                info = directory.lstat()
            sticky_tmp = (
                directory in {Path("/tmp"), Path("/var/tmp")}  # noqa: S108
                and info.st_mode & stat.S_ISVTX
            )
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid not in {0, os.getuid()}
                or (info.st_mode & 0o022 and not sticky_tmp)
            ):
                raise PersistenceInstallError("consent directory ancestor is unsafe")
        info = parent.lstat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PersistenceInstallError("consent directory must be private and user owned")
        return True

    def _receipt_bytes(self) -> bytes | None:
        if not self._state_directory(create=False):
            return None
        try:
            info = self.layout.receipt.lstat()
        except FileNotFoundError:
            return None
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise PersistenceInstallError("consent receipt is unsafe")
        return _read_bytes(self.layout.receipt, os.getuid(), _MAX_RECEIPT)

    def _decode_receipt(self, raw: bytes) -> Receipt:
        try:
            data = json.loads(raw, object_pairs_hook=_unique_object)
            if not isinstance(data, dict):
                raise ValueError
            version = data.get("version")
            keys = set(Receipt.__annotations__) - {"verification_profile_version"}
            if version == 2:
                keys.add("verification_profile_version")
            if set(data) != keys:
                raise ValueError
            if (
                type(data["version"]) is not int
                or data["version"] not in {1, 2}
                or (
                    version == 2
                    and (
                        type(data["verification_profile_version"]) is not int
                        or data["verification_profile_version"] != 2
                    )
                )
                or type(data["authorized_uid"]) is not int
                or data["authorized_uid"] != os.getuid()
                or not isinstance(data["transaction_id"], str)
                or len(data["transaction_id"]) != 32
                or any(c not in "0123456789abcdef" for c in data["transaction_id"])
                or not _digest(data["sandbox_report_sha256"])
            ):
                raise ValueError
            stamp = datetime.fromisoformat(data["consented_at"])
            if stamp.tzinfo is None or stamp.utcoffset() is None:
                raise ValueError
            files = data["files"]
            roles = set(self.layout.files) - ({"verifier"} if version == 1 else set())
            if not isinstance(files, dict) or set(files) != roles:
                raise ValueError
            if not all(_digest(digest) for digest in files.values()):
                raise ValueError
            runtime = data["runtime"]
            if not isinstance(runtime, list) or not 1 <= len(runtime) <= 64:
                raise ValueError
            if any(
                not isinstance(item, dict)
                or set(item) != {"path", "sha256"}
                or not isinstance(item["path"], str)
                or not item["path"].startswith("/")
                or not _digest(item["sha256"])
                for item in runtime
            ):
                raise ValueError
            return cast(Receipt, data)
        except (TypeError, ValueError, KeyError) as error:
            raise PersistenceInstallError("invalid consent receipt") from error

    def _snapshot(self) -> tuple[dict[str, str], bytes | None]:
        raw = self._receipt_bytes()
        present = {role: self._file(path, mode) for role, (path, mode) in self.layout.files.items()}
        if raw is None and not any(present.values()):
            return {}, None
        if raw is None:
            raise PersistenceRecoveryError("unowned or incomplete installation requires recovery")
        receipt = self._decode_receipt(raw)
        if any(exists != (role in receipt["files"]) for role, exists in present.items()):
            raise PersistenceRecoveryError("unowned or incomplete installation requires recovery")
        for role, (path, mode) in self.layout.files.items():
            if role in receipt["files"] and self._hash(path, mode) != receipt["files"][role]:
                raise PersistenceRecoveryError("installed files differ from consent receipt")
        try:
            policy = json.loads(
                _read_bytes(self.layout.files["policy"][0], self._owner, _MAX_RECEIPT),
                object_pairs_hook=_unique_object,
            )
            if (
                not isinstance(policy, dict)
                or set(policy) != {"version", "authorized_uid"}
                or type(policy["version"]) is not int
                or policy["version"] != 1
                or type(policy["authorized_uid"]) is not int
                or policy["authorized_uid"] != os.getuid()
            ):
                raise ValueError
        except (ValueError, TypeError) as error:
            raise PersistenceRecoveryError(
                "installed policy does not authorize this user"
            ) from error
        return receipt["files"], raw

    def _systemd_state(self) -> tuple[bool, bool]:
        for role, name in (("socket", _SOCKET), ("service", _SERVICE)):
            fragment = self._op("systemctl", "show", "--property=FragmentPath", "--value", name)
            if fragment and fragment != str(self.layout.files[role][0]):
                raise PersistenceInstallError("a foreign systemd fragment occupies the unit name")
            overrides = tuple(
                self._op("systemctl", "show", "--property=DropInPaths", "--value", name).split()
            )
            if role == "socket" and overrides:
                raise PersistenceInstallError("socket overrides require explicit review")
            try:
                validate_installed_overrides(overrides)
            except ValueError as error:
                raise PersistenceInstallError(
                    "systemd overrides do not match the reviewed profile"
                ) from error
        enabled = self._op("systemctl", "is-enabled", _SOCKET, allowed=(0, 1, 4))
        active = self._op("systemctl", "is-active", _SOCKET, allowed=(0, 3, 4))
        if enabled not in {"enabled", "disabled", "not-found"} or active not in {
            "active",
            "inactive",
            "failed",
            "unknown",
        }:
            raise PersistenceInstallError("unsupported systemd lifecycle state")
        return enabled == "enabled", active == "active"

    def _quiesce(self) -> None:
        fragment = self._op("systemctl", "show", "--property=FragmentPath", "--value", _SOCKET)
        if fragment:
            if fragment != str(self.layout.files["socket"][0]):
                raise PersistenceInstallError("refusing to stop a foreign systemd unit")
            self._op("systemctl", "stop", _SOCKET, _INSTANCES)
            self._op("systemctl", "disable", _SOCKET)
        else:
            # On first install no socket unit exists yet. A failed stop/disable
            # of that missing unit is not a collector failure. Still reap any
            # already loaded instances belonging to our exact template.
            enabled, active = self._systemd_state()
            if enabled or active:
                raise PersistenceInstallError("unowned systemd activity requires recovery")
            self._op("systemctl", "stop", _INSTANCES)

    def _move(self, source: Path, target: Path) -> None:
        try:
            target.lstat()
        except FileNotFoundError:
            pass
        else:
            raise PersistenceRecoveryError("refusing to overwrite an existing transaction path")
        self._op("mv", "--no-clobber", "--no-target-directory", "--", str(source), str(target))
        if source.exists() or not target.exists():
            raise PersistenceRecoveryError("transaction rename was not completed")

    def _sync_parents(self) -> None:
        self._op(
            "sync",
            "--",
            *(
                str(path)
                for path in sorted({p.parent for p, _ in self.layout.files.values()})
                if path.exists()
            ),
        )

    def _write_receipt(self, raw: bytes | None) -> None:
        if not self._state_directory(create=False):
            raise PersistenceInstallError("consent directory disappeared")
        self._receipt_bytes()  # Refuse unsafe existing receipt before replace/unlink.
        if raw is None:
            self.layout.receipt.unlink(missing_ok=True)
        else:
            if len(raw) > _MAX_RECEIPT:
                raise PersistenceInstallError("consent receipt exceeds bound")
            descriptor, name = tempfile.mkstemp(
                prefix=".persistence-consent-", dir=self.layout.receipt.parent
            )
            temporary = Path(name)
            try:
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self.layout.receipt)
            finally:
                temporary.unlink(missing_ok=True)
        directory = os.open(
            self.layout.receipt.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def _payloads(self) -> tuple[dict[str, bytes], tuple[RuntimeDependency, ...]]:
        binaries: dict[str, bytes] = {}
        dependencies: dict[Path, RuntimeDependency] = {}
        for role, source in (
            ("helper", self.layout.source),
            ("verifier", self.layout.verifier_source),
        ):
            artifact = inspect_artifact(source)
            for item in inspect_runtime(artifact):
                if item.path in dependencies and dependencies[item.path] != item:
                    raise PersistenceInstallError("runtime changed during preparation")
                dependencies[item.path] = item
            content = _read_bytes(source, os.getuid())
            if hashlib.sha256(content).hexdigest() != artifact.sha256:
                raise PersistenceInstallError("artifact changed after preparation")
            binaries[role] = content
        if len(dependencies) > 64:
            raise PersistenceInstallError("too many runtime dependency variants")
        units = render_units(os.getuid())
        return {
            **binaries,
            "policy": json.dumps(
                {"version": 1, "authorized_uid": os.getuid()}, sort_keys=True, separators=(",", ":")
            ).encode(),
            "socket": units[_SOCKET].encode(),
            "service": units[_SERVICE].encode(),
            "tmpfiles": (
                b"d /run/aegisx-persistence 0755 root root -\n"
                b"f /run/aegisx-persistence/rate 0600 root root -\n"
            ),
        }, tuple(dependencies[path] for path in sorted(dependencies))

    def _clean(self, old: dict[str, str], *, backups: bool) -> bool:
        clean = True
        for role, (path, mode) in self.layout.files.items():
            target = path.with_name(path.name + (".previous" if backups else ".installing"))
            try:
                if not self._file(target, mode if backups else None):
                    continue
                if backups and (role not in old or self._hash(target, mode) != old[role]):
                    raise PersistenceRecoveryError("backup differs from the previous installation")
                self._op("rm", "--force", "--", str(target))
            except _CommandCompletionUnknownError:
                raise
            except (OSError, PersistenceInstallError):
                clean = False
        return clean

    def _validate_activation(
        self,
        payloads: dict[str, bytes],
        runtime: tuple[RuntimeDependency, ...],
    ) -> None:
        for role, (path, mode) in self.layout.files.items():
            if self._hash(path, mode) != hashlib.sha256(payloads[role]).hexdigest():
                raise PersistenceInstallError("installed payload changed after verification")
        self._validate_runtime(runtime, ("helper", "verifier"))

    def _validate_runtime(
        self,
        expected: tuple[RuntimeDependency, ...],
        roles: tuple[str, ...],
    ) -> None:
        current: dict[Path, RuntimeDependency] = {}
        for role in roles:
            executable = self.layout.files[role][0]
            artifact = _inspect_file(executable, owner=self._owner, executable=True)
            for dependency in inspect_runtime(artifact):
                if dependency.path in current and current[dependency.path] != dependency:
                    raise PersistenceInstallError("runtime changed during activation check")
                current[dependency.path] = dependency
        if set(current.values()) != set(expected):
            raise PersistenceInstallError(
                "runtime resolver or dependency changed after preparation"
            )

    def _rollback(
        self,
        old: dict[str, str],
        raw: bytes | None,
        state: tuple[bool, bool] | None,
        quiesced: bool,
    ) -> bool:
        clean = True
        if quiesced:
            try:
                self._quiesce()
            except (OSError, PersistenceInstallError):
                # Activity is unknown: do not replace files beneath a process
                # we could not stop. Preserve both versions and the lock.
                return False
            for role, (path, mode) in self.layout.files.items():
                backup = path.with_name(path.name + ".previous")
                try:
                    if self._file(backup, mode):
                        if role not in old or self._hash(backup, mode) != old[role]:
                            raise PersistenceRecoveryError("unexpected backup during rollback")
                        if self._file(path, mode):
                            self._op("rm", "--force", "--", str(path))
                        self._move(backup, path)
                    elif role in old:
                        if self._hash(path, mode) != old[role]:
                            raise PersistenceRecoveryError("previous file is unavailable")
                    elif self._file(path, mode):
                        self._op("rm", "--force", "--", str(path))
                except _CommandCompletionUnknownError:
                    raise
                except (OSError, PersistenceInstallError):
                    clean = False
            if clean:
                try:
                    self._sync_parents()
                    self._op("systemctl", "daemon-reload")
                    if state and any(state):
                        if raw is None:
                            raise PersistenceRecoveryError("previous runtime receipt is missing")
                        previous = self._decode_receipt(raw)
                        self._validate_runtime(
                            tuple(
                                RuntimeDependency(Path(item["path"]), item["sha256"])
                                for item in previous["runtime"]
                            ),
                            tuple(role for role in ("helper", "verifier") if role in old),
                        )
                    if state and state[0]:
                        self._op("systemctl", "enable", _SOCKET)
                    if state and state[1]:
                        self._op("systemctl", "start", _SOCKET)
                except _CommandCompletionUnknownError:
                    raise
                except (OSError, PersistenceInstallError):
                    clean = False
        try:
            if self._receipt_bytes() != raw:
                self._write_receipt(raw)
        except (OSError, PersistenceInstallError):
            clean = False
        return self._clean(old, backups=False) and clean

    def install(
        self,
        *,
        confirmed: bool = False,
        verify: Callable[[], str] | None = None,
    ) -> TransactionResult:
        if os.getuid() == 0 or os.getuid() != os.geteuid():
            raise PersistenceInstallError("lifecycle must run as the unprivileged invoking user")
        if confirmed is not True:
            raise PersistenceInstallError("explicit persistence installation consent is required")
        if verify is None:
            raise PersistenceInstallError("installed sandbox verification adapter is required")
        payloads, runtime = self._payloads()
        return self._transaction(payloads, runtime, verify)

    def disable(self, *, confirmed: bool = False) -> TransactionResult:
        if os.getuid() == 0 or os.getuid() != os.geteuid():
            raise PersistenceInstallError("lifecycle must run as the unprivileged invoking user")
        if confirmed is not True:
            raise PersistenceInstallError("explicit persistence disable confirmation is required")
        self._preflight()
        old, _raw = self._snapshot()
        if not old:
            return TransactionResult(changed=False)
        return self._transaction(None, (), None)

    def _transaction(
        self,
        payloads: dict[str, bytes] | None,
        runtime: tuple[RuntimeDependency, ...],
        verify: Callable[[], str] | None,
    ) -> TransactionResult:
        self._preflight()
        self._state_directory()
        self._directory(self.layout.lock.parent)
        self._op("mkdir", "--mode=0700", "--", str(self.layout.lock))
        old: dict[str, str] = {}
        raw: bytes | None = None
        state: tuple[bool, bool] | None = None
        snapshot = quiesced = committed = False
        clean = True
        try:
            old, raw = self._snapshot()
            snapshot = True
            state = self._systemd_state()
            if not old and any(state):
                raise PersistenceInstallError("unowned systemd activity requires recovery")
            if payloads is not None:
                with tempfile.TemporaryDirectory(prefix="aegisx-persistence-stage-") as name:
                    for role, content in payloads.items():
                        path, mode = self.layout.files[role]
                        self._directory(path.parent)
                        source = Path(name) / role
                        source.write_bytes(content)
                        staging = path.with_name(path.name + ".installing")
                        self._op(
                            "install",
                            f"--owner={self._owner}",
                            f"--group={0 if self._elevated_prefix else os.getgid()}",
                            f"--mode={mode:04o}",
                            "--",
                            str(source),
                            str(staging),
                        )
                        if self._hash(staging, mode) != hashlib.sha256(content).hexdigest():
                            raise PersistenceInstallError("staged payload hash changed")
                        self._op("sync", "--", str(staging))
            quiesced = True
            self._quiesce()
            for role, (path, mode) in self.layout.files.items():
                if role in old:
                    self._move(path, path.with_name(path.name + ".previous"))
                if payloads is not None:
                    self._move(path.with_name(path.name + ".installing"), path)
                    if self._hash(path, mode) != hashlib.sha256(payloads[role]).hexdigest():
                        raise PersistenceInstallError("activated payload hash changed")
            self._sync_parents()
            self._op("systemctl", "daemon-reload")
            if payloads is not None:
                self._op(
                    "systemd-tmpfiles",
                    "--create",
                    "--prefix=/run/aegisx-persistence",
                    str(self.layout.files["tmpfiles"][0]),
                )
                self._validate_rate(required=True)
                self._systemd_state()  # Reject effective overrides before starting.
                self._validate_activation(payloads, runtime)
                self._op("systemctl", "start", _SOCKET)
                report = verify() if verify else None
                if not _digest(report):
                    raise PersistenceInstallError(
                        "sandbox proof did not return a valid report digest"
                    )
                receipt = Receipt(
                    version=2,
                    verification_profile_version=2,
                    authorized_uid=os.getuid(),
                    transaction_id=uuid4().hex,
                    consented_at=datetime.now(UTC).isoformat(),
                    files={
                        role: hashlib.sha256(content).hexdigest()
                        for role, content in payloads.items()
                    },
                    runtime=[{"path": str(item.path), "sha256": item.sha256} for item in runtime],
                    sandbox_report_sha256=cast(str, report),
                )
                self._validate_activation(payloads, runtime)
                self._op("systemctl", "enable", _SOCKET)
                if self._systemd_state() != (True, True):
                    raise PersistenceInstallError("verified socket is not enabled and active")
                self._boot_link()
                self._validate_activation(payloads, runtime)
                self._write_receipt(
                    json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
                )
            else:
                self._write_receipt(None)
            committed = True
            clean = False
            clean = self._clean(old, backups=True)
        except BaseException as error:
            # Once the receipt is durable, backup deletion may have started.
            # Never attempt to reconstruct an old version that no longer exists.
            clean = False
            if committed:
                raise PersistenceRecoveryError(
                    "transaction committed; cleanup interrupted and lock requires recovery"
                ) from error
            if isinstance(error, _CommandCompletionUnknownError):
                # Killing sudo does not prove a privileged descendant exited.
                # Keep the lock/backups; an automatic restore could race it.
                raise
            clean = self._rollback(old, raw, state, quiesced) if snapshot else True
            if not clean:
                raise PersistenceRecoveryError(
                    "transaction failed; lock/backups require recovery"
                ) from error
            raise
        finally:
            if clean:
                try:
                    self._op("rmdir", "--", str(self.layout.lock))
                except (OSError, PersistenceInstallError) as error:
                    if not committed:
                        raise PersistenceRecoveryError(
                            "transaction lock requires recovery"
                        ) from error
                    clean = False
        return TransactionResult(changed=True, recovery_required=not clean)
