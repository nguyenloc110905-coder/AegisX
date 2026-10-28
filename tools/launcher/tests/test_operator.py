from pathlib import Path
from types import SimpleNamespace

import pytest

from aegisx_launcher.cli import main


@pytest.mark.parametrize(
    "args",
    [
        ["status", "--json"],
        ["events", "--limit", "5"],
        ["show", "event", "00000000-0000-0000-0000-000000000001"],
        ["watch", "--count", "2", "--json"],
        ["fd-summary", "--scan-limit", "100", "--json"],
    ],
)
def test_reads_stream_directly_without_runtime_or_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
) -> None:
    root = tmp_path / "project"
    api = root / "apps/api"
    (api / ".venv/bin").mkdir(parents=True)
    (api / "pyproject.toml").touch()
    (root / "compose.yaml").touch()
    (root / ".env.example").touch()
    interpreter = api / ".venv/bin/python"
    interpreter.symlink_to(Path("/usr/bin/python3"))
    monkeypatch.setenv("AEGISX_PROJECT_ROOT", str(root))

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("read command must not instantiate runtime or lock")

    monkeypatch.setattr("aegisx_launcher.cli.AegisXRuntime", forbidden)
    monkeypatch.setattr("aegisx_launcher.cli.LauncherState", SimpleNamespace(default=forbidden))
    calls = []

    def execute(argv: tuple[str, ...], **kwargs: object) -> int:
        calls.append((argv, kwargs))
        return 4

    monkeypatch.setattr("subprocess.call", execute)
    assert main(args) == 4
    assert calls == [
        (
            (
                str(interpreter),
                "-I",
                "-B",
                "-m",
                "aegisx_api.operator.cli",
                "--env-file",
                str(root / ".env.example"),
                *args,
            ),
            {"cwd": root},
        )
    ]


def test_missing_prepared_environment_does_not_install_or_start(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = tmp_path / "project"
    (root / "apps/api").mkdir(parents=True)
    (root / "apps/api/pyproject.toml").touch()
    (root / "compose.yaml").touch()
    (root / ".env.example").touch()
    monkeypatch.setenv("AEGISX_PROJECT_ROOT", str(root))
    assert main(["events"]) == 1
    assert "uv sync --project apps/api" in capsys.readouterr().err


@pytest.mark.parametrize(
    "args",
    [
        ["--no-ui", "status"],
        ["--yes", "events"],
        ["--dry-run", "watch"],
        ["--apply", "incidents"],
    ],
)
def test_legacy_flags_before_read_commands_cannot_start_stack(
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("operator syntax must refuse before project/runtime/lock access")

    monkeypatch.setattr("aegisx_launcher.cli.find_project_root", forbidden)
    monkeypatch.setattr("aegisx_launcher.cli.AegisXRuntime", forbidden)
    monkeypatch.setattr("aegisx_launcher.cli.LauncherState", SimpleNamespace(default=forbidden))
    with pytest.raises(SystemExit) as error:
        main(args)
    assert error.value.code == 2
