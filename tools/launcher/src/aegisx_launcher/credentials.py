"""Explicit credential capture consent; never authorization to perform a response."""

import os
import stat
import tempfile
from collections.abc import Callable
from pathlib import Path

from aegisx_launcher.installer import InstallError, RealtimeInstaller
from aegisx_launcher.realtime import RealtimeManager


class CredentialManager:
    def __init__(
        self,
        root: Path,
        *,
        installer: RealtimeInstaller | None = None,
        input_fn: Callable[[str], str] = input,
    ) -> None:
        self._root = root.resolve()
        self._installer = installer or RealtimeInstaller(self._root)
        self._input = input_fn
        self._configuration = RealtimeManager(self._root, installer=self._installer)

    def check(self) -> int:
        supported, messages = self._installer.check_credentials()
        for message in messages:
            print(message)
        return 0 if supported else 1

    def status(self) -> int:
        enabled, messages = self._installer.credential_status()
        for message in messages:
            print(message)
        print("Runtime coverage must be read from a fresh agent heartbeat; consent is not health.")
        return 0 if enabled else 1

    def _confirm(self, action: str, confirmed: bool, interactive: bool) -> bool:
        if confirmed:
            return True
        if not interactive:
            print(f"[refused] non-interactive credentials-{action} requires --yes")
            return False
        print(
            "Credential capture records task UID/GID and namespace transitions, "
            "including legitimate tools."
        )
        print("Lifecycle capture is retained; only CAP_BPF,CAP_PERFMON are granted to the helper.")
        print(
            "Install proof creates one isolated unprivileged namespace child; "
            "no host-root gain or blocking."
        )
        return self._input(f"Type '{action}' to confirm (no default): ").strip() == action

    def _environment_snapshot(self) -> tuple[bytes | None, int]:
        path = self._root / ".env"
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None, 0o600
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise InstallError(".env must be a safe invoking-user-owned regular file")
        return path.read_bytes(), info.st_mode & 0o777

    def _restore_environment(self, previous: bytes | None, mode: int) -> None:
        path = self._root / ".env"
        if previous is None:
            path.unlink(missing_ok=True)
        else:
            descriptor, name = tempfile.mkstemp(prefix=".credential-env-restore-", dir=path.parent)
            temporary = Path(name)
            try:
                with os.fdopen(descriptor, "wb") as stream:
                    os.fchmod(stream.fileno(), mode)
                    stream.write(previous)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)

    def enable(self, *, confirmed: bool, interactive: bool) -> int:
        if not self._confirm("enable", confirmed, interactive):
            return 2
        previous: bytes | None = None
        mode = 0o600
        changed = False
        try:
            if os.environ.get("AEGISX_CREDENTIAL_TELEMETRY", "true").lower() not in {"true", "1"}:
                raise InstallError("environment override prevents credential activation")
            if os.environ.get("AEGISX_REALTIME_MODE", "auto").lower() not in {"auto", "required"}:
                raise InstallError("environment override prevents realtime activation")
            supported, messages = self._installer.check_credentials()
            for message in messages:
                print(message)
            if not supported:
                return 1
            previous, mode = self._environment_snapshot()
            # LauncherState is held by the CLI and the service must be stopped.
            # Configuration is prepared first; any later proof/install failure
            # restores exact bytes while the install transaction restores artifacts.
            changed = True
            self._configuration._set_configuration("AEGISX_CREDENTIAL_TELEMETRY", "true")
            self._configuration._set_mode("auto")
            self._installer.install(credential_consent=True)
        except (InstallError, OSError) as error:
            if changed:
                try:
                    self._restore_environment(previous, mode)
                except (InstallError, OSError) as restore_error:
                    print(
                        "[failed] configuration rollback needs manual recovery: "
                        f"{type(restore_error).__name__}"
                    )
                    return 1
            print(f"[failed] {error}")
            return 1
        print("[ok] Credential consent installed; start AegisX and inspect actual coverage.")
        return 0

    def disable(self, *, confirmed: bool, interactive: bool) -> int:
        if not self._confirm("disable", confirmed, interactive):
            return 2
        try:
            previous, mode = self._environment_snapshot()
            self._configuration._set_configuration("AEGISX_CREDENTIAL_TELEMETRY", "false")
            try:
                self._installer.layout.credential_receipt.unlink(missing_ok=True)
            except OSError:
                self._restore_environment(previous, mode)
                raise
        except (InstallError, OSError) as error:
            print(f"[failed] {error}")
            return 1
        print("[ok] Credential capture disabled; lifecycle helper and all evidence preserved.")
        return 0
