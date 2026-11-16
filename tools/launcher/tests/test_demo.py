from pathlib import Path

from aegisx_launcher import cli
from aegisx_launcher.commands import CommandResult
from aegisx_launcher.runtime import AegisXRuntime


class DemoRunner:
    def __init__(self, *, available: bool = True, code: int = 0) -> None:
        self.available = available
        self.code = code
        self.calls: list[tuple[str, ...]] = []

    def executable_exists(self, executable: str) -> bool:
        return executable == "uv" and self.available

    def run(
        self, argv: tuple[str, ...], *, cwd: Path, timeout: float | None = None
    ) -> CommandResult:
        assert argv == (
            "uv",
            "run",
            "--env-file",
            str(cwd / ".env"),
            "--project",
            "apps/api",
            "python",
            "scripts/validate-execution-safely.py",
        )
        assert timeout == 180
        self.calls.append(argv)
        return CommandResult(
            argv, self.code, "[PASS] synthetic fixture result\n", "private diagnostic"
        )


def setup_runtime(tmp_path: Path, runner: DemoRunner) -> AegisXRuntime:
    script = tmp_path / "scripts/validate-execution-safely.py"
    script.parent.mkdir()
    script.write_text("# synthetic fixture; never executed by the double\n")
    return AegisXRuntime(tmp_path, tmp_path / ".env", runner=runner)


def test_demo_runs_only_the_fixed_unprivileged_harness(tmp_path: Path, capsys) -> None:
    runner = DemoRunner()
    assert setup_runtime(tmp_path, runner).demo() == 0
    assert "[PASS] synthetic fixture result" in capsys.readouterr().out


def test_demo_propagates_failure_without_exposing_subprocess_stderr(tmp_path: Path, capsys) -> None:
    runner = DemoRunner(code=1)
    assert setup_runtime(tmp_path, runner).demo() == 1
    output = capsys.readouterr().out
    assert "private diagnostic" not in output
    assert "[failed]" in output


def test_missing_uv_does_not_start_services_or_fixtures(tmp_path: Path) -> None:
    runner = DemoRunner(available=False)
    assert setup_runtime(tmp_path, runner).demo() == 1
    assert runner.calls == []


def test_root_demo_is_refused_before_any_command(tmp_path: Path, monkeypatch) -> None:
    runner = DemoRunner()
    monkeypatch.setattr("aegisx_launcher.runtime.os.geteuid", lambda: 0)
    assert setup_runtime(tmp_path, runner).demo() == 2
    assert runner.calls == []


def test_demo_dispatch_does_not_take_the_running_stack_lock(tmp_path: Path, monkeypatch) -> None:
    class Runtime:
        def demo(self) -> int:
            return 17

    monkeypatch.setattr(cli, "find_project_root", lambda: tmp_path)
    monkeypatch.setattr(cli, "select_env_file", lambda root: root / ".env")
    monkeypatch.setattr(cli, "AegisXRuntime", lambda root, env: Runtime())

    def forbidden_lock():
        raise AssertionError("demo must coexist with aegisx run")

    monkeypatch.setattr(cli.LauncherState, "default", forbidden_lock)
    assert cli.main(["demo"]) == 17
