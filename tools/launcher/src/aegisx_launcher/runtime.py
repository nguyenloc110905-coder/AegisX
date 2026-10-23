import os
import shlex
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from aegisx_launcher.commands import CommandResult, CommandRunner
from aegisx_launcher.compose import ComposeProvider, discover_compose_providers

API_READY_URL = "http://127.0.0.1:8000/health/ready"


class Process(Protocol):
    def poll(self) -> int | None: ...

    def terminate(self) -> None: ...

    def wait(self, timeout: float | None = None) -> int: ...

    def kill(self) -> None: ...


class Runner(Protocol):
    def executable_exists(self, executable: str) -> bool: ...

    def run(
        self,
        argv: tuple[str, ...],
        *,
        cwd: Path,
        timeout: float | None = None,
    ) -> CommandResult: ...


def _probe_url(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=1) as response:  # noqa: S310
            return 200 <= int(response.status) < 300
    except (OSError, urllib.error.URLError):
        return False


def wait_for_readiness(
    url: str,
    timeout: float,
    *,
    probe: Callable[[str], bool] = _probe_url,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> bool:
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        if probe(url):
            return True
        sleep(0.25)
    return False


def _spawn_process(argv: tuple[str, ...], *, cwd: Path, quiet: bool = False) -> Process:
    output = subprocess.DEVNULL if quiet else None
    return subprocess.Popen(  # noqa: S603
        argv,
        cwd=cwd,
        stdout=output,
        stderr=output,
    )


class AegisXRuntime:
    def __init__(
        self,
        root: Path,
        env_file: Path,
        *,
        runner: Runner | None = None,
        providers: tuple[ComposeProvider, ...] | None = None,
        process_factory: Callable[..., Process] = _spawn_process,
        readiness_waiter: Callable[[str, float], bool] = wait_for_readiness,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._root = root
        self._env_file = env_file
        self._runner = runner or CommandRunner()
        self._configured_providers = providers
        self._process_factory = process_factory
        self._readiness_waiter = readiness_waiter
        self._sleep = sleep

    def _providers(self) -> tuple[ComposeProvider, ...]:
        if self._configured_providers is not None:
            return self._configured_providers
        return discover_compose_providers(self._runner, self._root, self._env_file)

    def doctor(self) -> int:
        if not self._runner.executable_exists("uv"):
            print("[failed] uv is not available on PATH")
            return 1
        providers = self._providers()
        if not providers:
            print("[failed] no valid Docker or Podman Compose provider")
            return 1
        print(f"[ok] project: {self._root}")
        print(f"[ok] environment: {self._env_file.name}")
        print(f"[ok] compose: {providers[0].name}")
        return 0

    def stop(self) -> int:
        for provider in self._providers():
            result = self._runner.run(
                provider.argv(self._env_file, "stop", "postgres"),
                cwd=self._root,
                timeout=60,
            )
            if result.returncode == 0:
                print(f"[ok] stopped PostgreSQL using {provider.name}")
                return 0
        print("[failed] could not stop PostgreSQL with any Compose provider")
        return 1

    def dev_reset(self, *, confirmed: bool) -> int:
        if not confirmed:
            print("[refused] dev-reset requires explicit confirmation: aegisx dev-reset --yes")
            return 2
        environment = self._selected_environment()
        if environment != "development":
            print(
                f"[refused] dev-reset is restricted to development; selected environment: "
                f"{environment or 'invalid'}"
            )
            return 2
        providers = self._providers()
        if not providers:
            print("[failed] no valid Docker or Podman Compose provider")
            return 1
        print("[warning] All local AegisX PostgreSQL evidence will be unrecoverable.")
        for provider in providers:
            result = self._runner.run(
                provider.argv(self._env_file, "down", "--volumes", "--remove-orphans"),
                cwd=self._root,
                timeout=120,
            )
            if result.returncode == 0:
                print(
                    "[ok] PostgreSQL evidence was removed; "
                    "agent identity and outbox were preserved."
                )
                return 0
            print(f"[retry] {provider.name} could not reset development data")
        print("[failed] development data could not be reset with any Compose provider")
        return 1

    def _selected_environment(self) -> str:
        for variable in ("AEGISX_ENV", "AEGISX_ENVIRONMENT"):
            if variable in os.environ:
                return os.environ[variable].strip().lower()
        try:
            lines = self._env_file.read_text(encoding="utf-8").splitlines()
        except OSError:
            return ""
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, raw_value = stripped.split("=", 1)
            if key.strip() not in {"AEGISX_ENV", "AEGISX_ENVIRONMENT"}:
                continue
            try:
                values = shlex.split(raw_value, comments=True, posix=True)
            except ValueError:
                return ""
            return values[0].strip().lower() if len(values) == 1 else ""
        return "development"

    def _start_postgres(
        self, providers: tuple[ComposeProvider, ...]
    ) -> tuple[ComposeProvider | None, bool]:
        for candidate in providers:
            status = self._runner.run(
                candidate.argv(
                    self._env_file, "ps", "--services", "--status", "running", "postgres"
                ),
                cwd=self._root,
                timeout=30,
            )
            was_running = status.returncode == 0 and "postgres" in status.stdout.splitlines()
            try:
                started = self._runner.run(
                    candidate.argv(self._env_file, "up", "-d", "--wait", "postgres"),
                    cwd=self._root,
                    timeout=120,
                )
                if (
                    started.returncode != 0
                    and candidate.command[0] == "podman"
                    and self._runner.executable_exists("systemctl")
                ):
                    socket = self._runner.run(
                        ("systemctl", "--user", "start", "podman.socket"),
                        cwd=self._root,
                        timeout=30,
                    )
                    if socket.returncode == 0:
                        started = self._runner.run(
                            candidate.argv(self._env_file, "up", "-d", "--wait", "postgres"),
                            cwd=self._root,
                            timeout=120,
                        )
            except (KeyboardInterrupt, OSError):
                # A detached container may already exist even though up never returned.
                # An unknown pre-start status is not proof we own that database.
                if status.returncode == 0 and not was_running:
                    self._runner.run(
                        candidate.argv(self._env_file, "stop", "postgres"),
                        cwd=self._root,
                        timeout=60,
                    )
                raise
            if started.returncode == 0:
                print(f"[ok] PostgreSQL ready via {candidate.name}")
                return candidate, not was_running
            if not was_running:
                self._runner.run(
                    candidate.argv(self._env_file, "stop", "postgres"),
                    cwd=self._root,
                    timeout=30,
                )
            print(f"[retry] {candidate.name} could not start PostgreSQL")
        print("[failed] PostgreSQL could not be started")
        return None, False

    def _prepare_api(self) -> bool:
        setup_commands = (
            ("uv", "sync", "--project", "apps/api", "--all-groups"),
            (
                "uv",
                "run",
                "--project",
                "apps/api",
                "alembic",
                "-c",
                "apps/api/alembic.ini",
                "upgrade",
                "head",
            ),
        )
        for argv in setup_commands:
            result = self._runner.run(argv, cwd=self._root, timeout=900)
            if result.returncode != 0:
                print(
                    f"[failed] setup command exited with code {result.returncode}: "
                    f"{argv[1]} ({result.diagnostic()})"
                )
                return False
        return True

    def _maintenance(self, argv: tuple[str, ...]) -> int:
        if not self._runner.executable_exists("uv"):
            print("[failed] uv is required; install it from https://docs.astral.sh/uv/")
            return 1
        providers = self._providers()
        if not providers:
            print("[failed] no valid Docker or Podman Compose provider")
            return 1
        provider, postgres_started_here = self._start_postgres(providers)
        if provider is None:
            return 1
        try:
            if not self._prepare_api():
                return 1
            result = self._runner.run(argv, cwd=self._root, timeout=900)
            if result.stdout:
                print(result.stdout.rstrip())
            if result.returncode != 0:
                print(
                    f"[failed] maintenance command exited with code {result.returncode}: "
                    f"{result.diagnostic()}"
                )
            return result.returncode
        finally:
            if postgres_started_here:
                self._runner.run(
                    provider.argv(self._env_file, "stop", "postgres"),
                    cwd=self._root,
                    timeout=60,
                )

    def data_status(self) -> int:
        return self._maintenance(
            ("uv", "run", "--project", "apps/api", "aegisx-maintenance", "data-status")
        )

    def prune(self, *, apply: bool, confirmed: bool) -> int:
        if apply and not confirmed:
            print("[refused] prune --apply requires explicit confirmation: --yes")
            return 2
        mode = ("--apply", "--yes") if apply else ("--dry-run",)
        return self._maintenance(
            ("uv", "run", "--project", "apps/api", "aegisx-maintenance", "prune", *mode)
        )

    def _local_maintenance(self, command: tuple[str, ...]) -> int:
        if not self._runner.executable_exists("uv"):
            print("[failed] uv is required; install it from https://docs.astral.sh/uv/")
            return 1
        sync = self._runner.run(
            ("uv", "sync", "--project", "apps/agent", "--all-groups"),
            cwd=self._root,
            timeout=900,
        )
        if sync.returncode != 0:
            print(f"[failed] local agent setup failed: {sync.diagnostic()}")
            return sync.returncode
        result = self._runner.run(
            ("uv", "run", "--project", "apps/agent", "aegisx-agent", *command),
            cwd=self._root,
            timeout=900,
        )
        if result.stdout:
            print(result.stdout.rstrip())
        if result.returncode != 0:
            print(
                f"[failed] local maintenance exited with code {result.returncode}: "
                f"{result.diagnostic()}"
            )
        return result.returncode

    def local_data_status(self) -> int:
        return self._local_maintenance(("local-data-status",))

    def local_verify(self) -> int:
        return self._local_maintenance(("local-verify",))

    def local_prune(self, *, apply: bool, confirmed: bool) -> int:
        if apply and not confirmed:
            print("[refused] local-prune --apply requires explicit confirmation: --yes")
            return 2
        mode = ("--apply", "--yes") if apply else ("--dry-run",)
        return self._local_maintenance(("local-prune", *mode))

    def run(self, *, show_ui: bool = False, prepared: bool = False) -> int:
        # Compatibility argument only: operator queries are separate CLI processes.
        api_python = self._root / "apps/api/.venv/bin/python"
        agent_python = self._root / "apps/agent/.venv/bin/python"
        if prepared and any(
            not path.is_file() or not os.access(path, os.X_OK)
            for path in (api_python, agent_python)
        ):
            print("[failed] prepared API/agent environments missing; rerun installation")
            return 1
        if not prepared and not self._runner.executable_exists("uv"):
            print("[failed] uv is required; install it from https://docs.astral.sh/uv/")
            return 1
        providers = self._providers()
        if not providers:
            print("[failed] no valid Docker or Podman Compose provider")
            return 1

        provider = None
        postgres_started_here = False
        api_process: Process | None = None
        agent_process: Process | None = None
        try:
            provider, postgres_started_here = self._start_postgres(providers)
            if provider is None:
                return 1
            setup_commands: tuple[tuple[str, ...], ...] = (
                ("uv", "sync", "--project", "apps/api", "--all-groups"),
                ("uv", "sync", "--project", "apps/agent", "--all-groups"),
                (
                    "uv",
                    "run",
                    "--project",
                    "apps/api",
                    "alembic",
                    "-c",
                    "apps/api/alembic.ini",
                    "upgrade",
                    "head",
                ),
            )
            if prepared:
                setup_commands = (
                    (
                        str(api_python),
                        "-I",
                        "-B",
                        "-m",
                        "alembic",
                        "-c",
                        "apps/api/alembic.ini",
                        "upgrade",
                        "head",
                    ),
                )
            for argv in setup_commands:
                result = self._runner.run(argv, cwd=self._root, timeout=900)
                if result.returncode != 0:
                    print(
                        f"[failed] setup command exited with code {result.returncode}: "
                        f"{argv[1]} ({result.diagnostic()})"
                    )
                    return 1

            api_argv = (
                "uv",
                "run",
                "--project",
                "apps/api",
                "uvicorn",
                "aegisx_api.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                "8000",
            )
            if prepared:
                api_argv = (str(api_python), "-I", "-B", "-m", "uvicorn", *api_argv[5:])
            api_process = self._process_factory(api_argv, cwd=self._root, quiet=False)
            if not self._readiness_waiter(API_READY_URL, 30):
                print("[failed] API readiness timed out after 30 seconds")
                return 1

            agent_argv = ("uv", "run", "--project", "apps/agent", "aegisx-agent", "run")
            if prepared:
                agent_argv = (
                    str(agent_python),
                    "-I",
                    "-B",
                    "-c",
                    "from aegisx_agent.cli import main; main()",
                    "run",
                )
            agent_process = self._process_factory(agent_argv, cwd=self._root, quiet=False)
            print("[ok] AegisX is running; press Ctrl+C to stop")

            while True:
                api_code = api_process.poll()
                if api_code is not None:
                    return api_code
                agent_code = agent_process.poll()
                if agent_code is not None:
                    return agent_code
                self._sleep(0.25)
        except KeyboardInterrupt:
            return 130
        finally:
            self._terminate(agent_process)
            self._terminate(api_process)
            if postgres_started_here and provider is not None:
                self._runner.run(
                    provider.argv(self._env_file, "stop", "postgres"),
                    cwd=self._root,
                    timeout=60,
                )

    @staticmethod
    def _terminate(process: Process | None) -> None:
        if process is None or process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except (TimeoutError, subprocess.TimeoutExpired):
            process.kill()
            process.wait(timeout=5)
