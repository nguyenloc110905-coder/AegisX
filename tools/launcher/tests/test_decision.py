from pathlib import Path
from types import SimpleNamespace

import pytest

from aegisx_launcher.cli import main


@pytest.fixture
def prepared(tmp_path, monkeypatch):
    root = tmp_path / "project"
    (root / "apps/api/.venv/bin").mkdir(parents=True)
    (root / "apps/api/pyproject.toml").touch()
    (root / "compose.yaml").touch()
    (root / ".env.example").touch()
    interpreter = root / "apps/api/.venv/bin/python"
    interpreter.symlink_to(Path("/usr/bin/python3"))
    monkeypatch.setenv("AEGISX_PROJECT_ROOT", str(root))

    def forbidden(*args, **kwargs):
        pytest.fail("decision command must not start runtime, install dependencies or lock")

    monkeypatch.setattr("aegisx_launcher.cli.AegisXRuntime", forbidden)
    monkeypatch.setattr("aegisx_launcher.cli.LauncherState", SimpleNamespace(default=forbidden))
    return root, interpreter


@pytest.mark.parametrize(
    "arguments",
    [
        ["show", "uuid", "--json"],
        ["evaluate", "uuid", "--policy", "HUMAN_REVIEW_ONLY", "--policy-version", "1"],
    ],
)
def test_decision_has_dedicated_fixed_isolated_dispatch(prepared, monkeypatch, arguments):
    root, interpreter = prepared
    calls = []

    def execute(argv, **kwargs):
        calls.append((argv, kwargs))
        return 3

    monkeypatch.setattr("subprocess.call", execute)
    assert main(["decision", *arguments]) == 3
    assert calls == [
        (
            (
                str(interpreter),
                "-I",
                "-B",
                "-m",
                "aegisx_api.decision.cli",
                "--env-file",
                str(root / ".env.example"),
                *arguments,
            ),
            {"cwd": root},
        )
    ]


def test_decision_missing_prepared_interpreter_does_not_start_or_install(prepared, capsys):
    _, interpreter = prepared
    interpreter.unlink()
    assert main(["decision", "show", "uuid"]) == 1
    assert "uv sync --project apps/api" in capsys.readouterr().err


@pytest.mark.parametrize("error,expected", [(OSError("secret"), 1), (KeyboardInterrupt(), 130)])
def test_decision_dispatch_failure_is_sanitized(prepared, monkeypatch, capsys, error, expected):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr("subprocess.call", fail)
    assert main(["decision", "show", "uuid"]) == expected
    assert "secret" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "arguments",
    [
        ["--yes", "decision"],
        ["--yes", "decision", "show", "hostile\x1b[2J\u202e"],
        ["--no-ui", "decision", "show", "uuid", "--hostile\x1b[2J\u202e"],
        ["--apply", "decision", "evaluate", "uuid", "--policy", "hostile\x1b[2J\u202e"],
        ["--foreground", "decision", "execute", "hostile\x07\u202e"],
        ["--follow", "decision", "show", "uuid", "--action=hostile\x1b[2J\u202e"],
    ],
)
def test_lifecycle_flags_before_decision_are_sanitized_before_project_or_runtime_access(
    prepared, monkeypatch, capsys, arguments
):
    def forbidden(*args, **kwargs):
        pytest.fail("misplaced Decision syntax must refuse before project or subprocess access")

    monkeypatch.setattr("aegisx_launcher.cli.find_project_root", forbidden)
    monkeypatch.setattr("subprocess.call", forbidden)
    with pytest.raises(SystemExit) as error:
        main(arguments)
    assert error.value.code == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "hostile" not in output.err
    assert "\x1b" not in output.err and "\x07" not in output.err and "\u202e" not in output.err
