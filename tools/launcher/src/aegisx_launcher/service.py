"""Fixed ordinary-user service lifecycle; never run application Python as root."""

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from aegisx_launcher.commands import CommandResult, CommandRunner
from aegisx_launcher.runtime import Runner

UNIT = "aegisx.service"
_VENDOR_OVERRIDE = Path("/usr/lib/systemd/user/service.d/10-timeout-abort.conf")
_VENDOR_SHA256 = "65ada61f9dc2af8c0cf87c3c71fe0eea50a664c07d451cb478238aed64f1cf41"


class ServiceError(RuntimeError):
    pass


def _quote(value: str, *, command: bool = False) -> str:
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ServiceError("control characters in service paths are unsupported")
    value = value.replace("%", "%%")
    if command:
        value = value.replace("$", "$$")
    return json.dumps(value, ensure_ascii=False)


class ServiceManager:
    def __init__(
        self,
        root: Path,
        *,
        home: Path | None = None,
        runner: Runner | None = None,
        python: Path | None = None,
    ) -> None:
        self.root = root.resolve()
        self.home = home or Path.home()
        self.python = python or Path(sys.executable)
        self.runner = runner or CommandRunner()
        config = (
            Path(os.environ.get("XDG_CONFIG_HOME", self.home / ".config"))
            if home is None
            else home / ".config"
        )
        self.unit_path = config / "systemd/user" / UNIT

    def render(self) -> bytes:
        if str(self.root) != str(self.root).rstrip():
            raise ServiceError("trailing whitespace in service checkout path is unsupported")
        command = (
            str(self.python),
            "-I",
            "-B",
            "-m",
            "aegisx_launcher.service_worker",
            "--root",
            str(self.root),
        )
        search_path = f"{self.home}/.local/bin:/usr/local/bin:/usr/bin:/bin"
        return (
            "# Managed by AegisX launcher service v1\n"
            "[Unit]\nDescription=AegisX monitoring stack (ordinary user)\n"
            "StartLimitIntervalSec=300\nStartLimitBurst=3\n\n"
            "[Service]\nType=exec\n"
            f"WorkingDirectory={str(self.root).replace('%', '%%')}\n"
            f"Environment={_quote('PATH=' + search_path)}\n"
            "ExecStart=" + " ".join(_quote(part, command=True) for part in command) + "\n"
            "Restart=on-failure\nRestartSec=10\nTimeoutStopSec=90\nKillMode=mixed\n"
            "UMask=0077\nLimitCORE=0\nTimeoutAbortSec=10\n"
            "StandardOutput=journal\nStandardError=journal\n\n"
            "[Install]\nWantedBy=default.target\n"
        ).encode()

    def _call(self, argv: tuple[str, ...], *, timeout: float = 30) -> CommandResult:
        try:
            return self.runner.run(argv, cwd=self.root, timeout=timeout)
        except OSError:
            raise ServiceError("required service command is unavailable") from None

    def _require(
        self, argv: tuple[str, ...], message: str, *, timeout: float = 30
    ) -> CommandResult:
        result = self._call(argv, timeout=timeout)
        if result.returncode != 0:
            raise ServiceError(message)
        return result

    def _properties(self) -> dict[str, str]:
        result = self._call(
            (
                "systemctl",
                "--user",
                "show",
                UNIT,
                "--property=FragmentPath",
                "--property=DropInPaths",
                "--property=ActiveState",
                "--property=UnitFileState",
            )
        )
        # show may return4 for a nonexistent unit while still reporting properties.
        values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if "ActiveState" not in values:
            raise ServiceError("cannot inspect user service")
        return values

    def _read_unit(self) -> bytes | None:
        try:
            fd = os.open(self.unit_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        except OSError:
            raise ServiceError("refusing unsafe user service file") from None
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode):
                raise ServiceError("refusing non-regular user service file")
            raw = os.read(fd, 32769)
        finally:
            os.close(fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o022
            or len(raw) > 32768
            or raw != self.render()
        ):
            raise ServiceError("refusing foreign, modified or different-checkout user service")
        return raw

    @staticmethod
    def _vendor_compatible(dropins: str) -> bool:
        if dropins != str(_VENDOR_OVERRIDE):
            return False
        try:
            for parent in _VENDOR_OVERRIDE.parents:
                info = parent.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    return False
            fd = os.open(_VENDOR_OVERRIDE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                return (
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == 0
                    and info.st_nlink == 1
                    and not info.st_mode & 0o022
                    and info.st_size <= 32768
                    and hashlib.sha256(os.read(fd, 32769)).hexdigest() == _VENDOR_SHA256
                )
            finally:
                os.close(fd)
        except OSError:
            return False

    def installed(self) -> bool:
        return self._read_unit() is not None

    def _preflight(self, *, owned: bool = False) -> dict[str, str]:
        if os.getuid() == 0 or os.getuid() != os.geteuid():
            raise ServiceError("service management requires the ordinary installing user")
        self._require(
            ("systemctl", "--user", "show", "--property=Version", "--value"),
            "systemd user manager is unavailable; no background service was installed",
        )
        raw = self._read_unit()
        properties = self._properties()
        dropins = properties.get("DropInPaths", "")
        if (dropins and not self._vendor_compatible(dropins)) or properties.get(
            "FragmentPath", ""
        ) not in (
            "",
            str(self.unit_path),
        ):
            raise ServiceError("refusing foreign service fragment or drop-ins")
        if raw is None and properties["ActiveState"] not in ("inactive", "failed"):
            raise ServiceError("refusing an unowned active/transient service")
        if owned and (raw is None or properties.get("FragmentPath") != str(self.unit_path)):
            raise ServiceError("background service is not installed; run aegisx service-install")
        return properties

    def _prepare(self) -> None:
        for package, module in (
            ("api", "uvicorn, alembic, aegisx_api.main"),
            ("agent", "aegisx_agent.cli"),
        ):
            self._require(
                ("uv", "sync", "--project", f"apps/{package}", "--all-groups"),
                "ordinary-user dependency preparation failed",
                timeout=900,
            )
            self._require(
                (
                    str(self.root / f"apps/{package}/.venv/bin/python"),
                    "-I",
                    "-B",
                    "-c",
                    f"import {module}",
                ),
                "prepared application imports failed",
            )

    def _linger(self) -> str:
        result = self._call(
            ("loginctl", "show-user", str(os.getuid()), "--property=Linger", "--value")
        )
        return result.stdout.strip() if result.returncode == 0 else "unknown"

    def _ensure_linger(self) -> None:
        if self._linger() != "yes":
            result = self._call(
                ("loginctl", "--no-ask-password", "enable-linger", str(os.getuid()))
            )
            if result.returncode != 0 or self._linger() != "yes":
                raise ServiceError(
                    "boot startup not enabled; authenticate in your terminal with: "
                    f"sudo /usr/bin/loginctl enable-linger {os.getuid()}, then retry installation"
                )

    def _write(self) -> None:
        for parent in (
            self.unit_path.parent.parent.parent,
            self.unit_path.parent.parent,
            self.unit_path.parent,
        ):
            if parent.is_symlink():
                raise ServiceError("refusing symlinked user-unit directory")
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor, name = tempfile.mkstemp(
            prefix=".aegisx-", suffix=".service", dir=self.unit_path.parent
        )
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "wb") as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(self.render())
                output.flush()
                os.fsync(output.fileno())
            self._require(
                ("systemd-analyze", "--user", "verify", str(temporary)),
                "rendered user unit was rejected",
            )
            self._read_unit()  # Do not overwrite a newly appeared foreign unit.
            os.replace(temporary, self.unit_path)
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _failure(error: ServiceError) -> int:
        print(f"[failed] {error}", file=sys.stderr)
        return 1

    def install(self, *, confirmed: bool = False) -> int:
        if not confirmed:
            print(
                "[refused] service-install requires --yes after reading boot/monitoring consent",
                file=sys.stderr,
            )
            return 2
        try:
            self._preflight()
            print("Preparing ordinary-user environments; no new realtime privilege is granted.")
            self._prepare()
            self._ensure_linger()
            self._write()
            self._require(("systemctl", "--user", "daemon-reload"), "user manager reload failed")
            self._preflight(owned=True)
            self._require(
                ("systemctl", "--user", "enable", "--now", UNIT),
                "user service enable/start failed; inspect service-status/logs",
                timeout=100,
            )
            print("[ok] background/boot service enabled; collector health: aegisx status")
            return 0
        except ServiceError as error:
            return self._failure(error)

    def _action(self, action: str) -> int:
        try:
            self._preflight(owned=True)
            args = ("systemctl", "--user", action, UNIT)
            self._require(args, "background service operation failed", timeout=100)
            print(f"[ok] service {action}; this is not proof of collector health")
            return 0
        except ServiceError as error:
            return self._failure(error)

    def start(self) -> int:
        return self._action("start")

    def stop(self) -> int:
        return self._action("stop")

    def restart(self) -> int:
        return self._action("restart")

    def disable(self, *, confirmed: bool = False) -> int:
        if not confirmed:
            print("[refused] service-disable requires --yes", file=sys.stderr)
            return 2
        try:
            self._preflight(owned=True)
            self._require(
                ("systemctl", "--user", "disable", "--now", UNIT),
                "service disable failed",
                timeout=100,
            )
            print("[ok] service disabled; evidence and account linger retained")
            return 0
        except ServiceError as error:
            return self._failure(error)

    def uninstall(self, *, confirmed: bool = False) -> int:
        result = self.disable(confirmed=confirmed)
        if result:
            return result
        try:
            self._read_unit()
            self.unit_path.unlink()
            self._require(("systemctl", "--user", "daemon-reload"), "user manager reload failed")
            print("[ok] user unit removed; evidence, helpers and linger retained")
            return 0
        except (ServiceError, OSError):
            return self._failure(ServiceError("service removal incomplete; inspect user manager"))

    def status(self) -> int:
        try:
            values = self._preflight()
            print(
                f"unit={UNIT} installed={str(self.installed()).lower()} "
                f"active={values['ActiveState']} enabled={values.get('UnitFileState', 'unknown')} "
                f"linger={self._linger()}"
            )
            print("Service state is not collector health; use aegisx status/realtime-status.")
            return 0
        except ServiceError as error:
            return self._failure(error)

    def logs(self, *, follow: bool = False) -> int:
        try:
            self._preflight(owned=True)
            return subprocess.call(  # noqa: S603 - fixed owned unit journal, no shell
                (
                    "/usr/bin/journalctl",
                    "--user-unit",
                    UNIT,
                    "--no-pager",
                    "--lines=100",
                    *(("--follow",) if follow else ()),
                )
            )
        except KeyboardInterrupt:
            return 130
        except (ServiceError, OSError):
            return self._failure(ServiceError("service journal unavailable"))
