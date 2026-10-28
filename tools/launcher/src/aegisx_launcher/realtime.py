import os
import tempfile
from collections.abc import Callable
from pathlib import Path

from aegisx_launcher.installer import InstallError, RealtimeInstaller, default_state_directory


class RealtimeManager:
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

    @staticmethod
    def _print_messages(messages: tuple[str, ...]) -> None:
        for message in messages:
            print(message)

    def check(self) -> int:
        supported, messages = self._installer.check()
        self._print_messages(messages)
        print(
            "[ok] realtime prerequisites passed" if supported else "[failed] realtime unavailable"
        )
        return 0 if supported else 1

    def status(self) -> int:
        enabled, messages = self._installer.status()
        self._print_messages(messages)
        mode, source = self._configured_mode()
        print(f"agent_mode={mode} source={source}")
        if enabled and mode not in {"auto", "required"}:
            print("[warning] helper is installed but the agent is configured for Standard polling")
            return 1
        return 0 if enabled else 1

    def _configured_mode(self) -> tuple[str, str]:
        if "AEGISX_REALTIME_MODE" in os.environ:
            return os.environ["AEGISX_REALTIME_MODE"].strip().lower(), "environment"
        environment = self._root / ".env"
        try:
            lines = environment.read_text(encoding="utf-8").splitlines()
        except OSError:
            return "off", "default"
        key = "AEGISX_REALTIME_MODE"
        for line in reversed(lines):
            stripped = line.strip()
            if stripped.startswith("export "):
                stripped = stripped.removeprefix("export ").lstrip()
            if stripped.startswith(f"{key}="):
                return stripped.split("=", 1)[1].strip().strip("\"'").lower(), ".env"
        return "off", "default"

    def _set_mode(self, mode: str) -> None:
        self._set_configuration("AEGISX_REALTIME_MODE", mode)

    def _set_configuration(self, key: str, mode: str) -> None:
        environment = self._root / ".env"
        if environment.is_symlink():
            raise InstallError("refusing symlink .env path")
        if environment.exists():
            details = environment.lstat()
            if not environment.is_file() or details.st_uid != os.getuid():
                raise InstallError(".env must be a regular file owned by the invoking user")
            if details.st_mode & 0o022:
                raise InstallError(".env must not be group/world-writable")
        try:
            lines = environment.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            example = self._root / ".env.example"
            try:
                lines = example.read_text(encoding="utf-8").splitlines()
            except FileNotFoundError:
                lines = []
            except OSError as error:
                raise InstallError(f"could not read environment template: {error}") from error
        except OSError as error:
            raise InstallError(f"could not read agent environment: {error}") from error
        replacement = f"{key}={mode}"
        output: list[str] = []
        replaced = False
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("export "):
                stripped = stripped.removeprefix("export ").lstrip()
            if stripped.startswith(f"{key}="):
                if not replaced:
                    output.append(replacement)
                    replaced = True
                continue
            output.append(line)
        if not replaced:
            if output and output[-1]:
                output.append("")
            output.append(replacement)
        environment.parent.mkdir(parents=True, exist_ok=True)
        descriptor, name = tempfile.mkstemp(prefix=".env-realtime-", dir=environment.parent)
        temporary = Path(name)
        try:
            if environment.exists():
                os.fchmod(descriptor, environment.stat().st_mode & 0o777)
            else:
                os.fchmod(descriptor, 0o600)
            os.write(descriptor, ("\n".join(output) + "\n").encode("utf-8"))
            os.fsync(descriptor)
            os.close(descriptor)
            descriptor = -1
            os.replace(temporary, environment)
        except OSError as error:
            raise InstallError(f"could not persist realtime mode: {error}") from error
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            temporary.unlink(missing_ok=True)

    def enable(self, *, confirmed: bool, interactive: bool) -> int:
        if not confirmed:
            if not interactive:
                print("[refused] non-interactive realtime-enable requires --yes")
                return 2
            print("Enhanced realtime observes Linux process fork/exec/exit using eBPF.")
            print("It grants only CAP_BPF and CAP_PERFMON to a small root-owned helper.")
            print("The Python agent remains unprivileged; this does not block or kill processes.")
            print("  1  Enhanced realtime")
            print("  2  Standard polling only (no change)")
            print("  q  Cancel (no change)")
            choice = self._input("Choose 1, 2, or q (no default): ").strip().lower()
            if choice in {"2", "q", "quit", "cancel"}:
                print("[ok] no host changes were made; Standard polling remains selected")
                return 0
            if choice != "1":
                print("[refused] no selection was made")
                return 2
        try:
            environment_override = os.environ.get("AEGISX_REALTIME_MODE")
            if environment_override is not None and environment_override.strip().lower() not in {
                "auto",
                "required",
            }:
                raise InstallError(
                    "AEGISX_REALTIME_MODE environment override prevents activation; "
                    "unset it or set it to auto"
                )
            supported, messages = self._installer.check()
            self._print_messages(messages)
            if not supported:
                print("[failed] realtime prerequisites did not pass; polling remains active")
                return 1
            self._installer.install()
            try:
                self._set_mode("auto")
            except InstallError:
                self._installer.disable()
                raise
        except InstallError as error:
            print(f"[failed] {error}")
            return 1
        print("[ok] Enhanced realtime enabled; restart AegisX to activate it")
        return 0

    def disable(self, *, confirmed: bool, interactive: bool) -> int:
        if not confirmed:
            if not interactive:
                print("[refused] non-interactive realtime-disable requires --yes")
                return 2
            answer = self._input(
                "Type 'disable' to remove realtime privilege and return to polling: "
            ).strip()
            if answer != "disable":
                print("[ok] no host changes were made")
                return 0
        try:
            self._installer.disable()
            self._set_mode("off")
            baseline = default_state_directory() / "process-state.json"
            if baseline.is_symlink():
                raise InstallError("refusing symlink polling baseline path")
            baseline.unlink(missing_ok=True)
        except OSError as error:
            print(f"[failed] polling baseline handoff could not be established: {error}")
            return 1
        except InstallError as error:
            print(f"[failed] {error}")
            return 1
        print(
            "[ok] Enhanced realtime disabled; evidence was preserved and the next polling "
            "snapshot will be baseline-only"
        )
        return 0


__all__ = ["RealtimeManager"]
