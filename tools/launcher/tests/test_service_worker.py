import signal
from pathlib import Path

import pytest
from test_runtime import FakeProcess, FakeProcessFactory, FakeRunner

from aegisx_launcher.compose import ComposeProvider
from aegisx_launcher.runtime import AegisXRuntime
from aegisx_launcher.state import LauncherState


def test_prepared_worker_does_not_install_dependencies_at_startup(tmp_path: Path) -> None:
    for package in ("api", "agent"):
        python = tmp_path / f"apps/{package}/.venv/bin/python"
        python.parent.mkdir(parents=True)
        python.touch(mode=0o755)
    runner = FakeRunner(lambda _: (0, "", ""))
    processes = FakeProcessFactory([FakeProcess([7]), FakeProcess([None])])
    runtime = AegisXRuntime(
        tmp_path,
        tmp_path / ".env",
        runner=runner,
        providers=(ComposeProvider(("podman", "compose")),),
        process_factory=processes,
        readiness_waiter=lambda *_: True,
    )
    assert runtime.run(prepared=True) == 7
    assert all("sync" not in call for call in runner.calls)
    assert any(
        call[:5] == (str(tmp_path / "apps/api/.venv/bin/python"), "-I", "-B", "-m", "alembic")
        for call in runner.calls
    )
    assert processes.calls[0][:5] == (
        str(tmp_path / "apps/api/.venv/bin/python"),
        "-I",
        "-B",
        "-m",
        "uvicorn",
    )
    assert processes.calls[1] == (
        str(tmp_path / "apps/agent/.venv/bin/python"),
        "-I",
        "-B",
        "-c",
        "from aegisx_agent.cli import main; main()",
        "run",
    )


def test_missing_prepared_environment_does_not_start_database(tmp_path: Path) -> None:
    runner = FakeRunner(lambda _: (0, "", ""))
    runtime = AegisXRuntime(
        tmp_path,
        tmp_path / ".env",
        runner=runner,
        providers=(ComposeProvider(("podman", "compose")),),
    )
    assert runtime.run(prepared=True) == 1
    assert runner.calls == []


@pytest.mark.parametrize(
    "status_code,was_running,stop_expected", [(0, False, True), (0, True, False), (1, False, False)]
)
def test_interrupted_database_start_cleans_only_newly_owned_database(
    tmp_path: Path, status_code: int, was_running: bool, stop_expected: bool
) -> None:
    def command(argv: tuple[str, ...]) -> tuple[int, str, str]:
        if "ps" in argv:
            return status_code, "postgres\n" if was_running else "", ""
        if "up" in argv:
            raise KeyboardInterrupt
        return 0, "", ""

    runner = FakeRunner(command)
    runtime = AegisXRuntime(
        tmp_path,
        tmp_path / ".env",
        runner=runner,
        providers=(ComposeProvider(("podman", "compose")),),
    )
    assert runtime.run() == 130
    assert any("stop" in call for call in runner.calls) is stop_expected


@pytest.mark.parametrize("result", [0, 4, 130])
def test_unexpected_stack_exit_is_failure_for_service_restart(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    result: int,
) -> None:
    from aegisx_launcher import service_worker

    (tmp_path / ".env").touch()
    monkeypatch.setattr(
        service_worker.LauncherState, "default", lambda: LauncherState(tmp_path / "launcher.json")
    )
    monkeypatch.setattr(service_worker.AegisXRuntime, "run", lambda self, **kw: result)
    assert service_worker.main(["--root", str(tmp_path)]) == 1


def test_sigterm_runs_owned_cleanup_and_restores_signal_handlers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aegisx_launcher import service_worker

    (tmp_path / ".env").touch()
    monkeypatch.setattr(
        service_worker.LauncherState, "default", lambda: LauncherState(tmp_path / "launcher.json")
    )
    previous = signal.getsignal(signal.SIGTERM)
    cleaned = []

    def run(self: object, **kwargs: object) -> int:
        assert kwargs["prepared"] is True
        try:
            signal.raise_signal(signal.SIGTERM)
        finally:
            cleaned.append(True)
        return 4

    monkeypatch.setattr(service_worker.AegisXRuntime, "run", run)
    assert service_worker.main(["--root", str(tmp_path)]) == 0
    assert cleaned == [True] and signal.getsignal(signal.SIGTERM) == previous
    assert not (tmp_path / "launcher.json").exists()
