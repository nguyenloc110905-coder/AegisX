from pathlib import Path

import pytest

from aegisx_launcher.cli import main


@pytest.mark.parametrize(
    "args,expected",
    [
        ([], "start"),
        (["run"], "start"),
        (["start"], "start"),
        (["restart"], "restart"),
        (["stop"], "stop"),
        (["service-status"], "status"),
        (["logs"], "logs:False"),
        (["logs", "--follow"], "logs:True"),
        (["service-install", "--yes"], "install:True"),
        (["service-disable", "--yes"], "disable:True"),
        (["service-uninstall", "--yes"], "uninstall:True"),
    ],
)
def test_background_lifecycle_is_separate_from_foreground_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    expected: str,
) -> None:
    root = tmp_path / "checkout"
    (root / "apps/api").mkdir(parents=True)
    (root / "apps/api/pyproject.toml").touch()
    (root / "compose.yaml").touch()
    (root / ".env.example").touch()
    monkeypatch.setenv("AEGISX_PROJECT_ROOT", str(root))
    selected = []

    class FakeService:
        def __init__(self, _root: Path) -> None:
            assert _root == root

        def installed(self) -> bool:
            return True

        def start(self) -> int:
            selected.append("start")
            return 0

        def restart(self) -> int:
            selected.append("restart")
            return 0

        def stop(self) -> int:
            selected.append("stop")
            return 0

        def status(self) -> int:
            selected.append("status")
            return 0

        def logs(self, *, follow: bool = False) -> int:
            selected.append(f"logs:{follow}")
            return 0

        def install(self, *, confirmed: bool = False) -> int:
            selected.append(f"install:{confirmed}")
            return 0

        def disable(self, *, confirmed: bool = False) -> int:
            selected.append(f"disable:{confirmed}")
            return 0

        def uninstall(self, *, confirmed: bool = False) -> int:
            selected.append(f"uninstall:{confirmed}")
            return 0

    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("background request must not instantiate foreground runtime")

    monkeypatch.setattr("aegisx_launcher.cli.ServiceManager", FakeService, raising=False)
    monkeypatch.setattr("aegisx_launcher.cli.AegisXRuntime", forbidden)
    assert main(args) == 0
    assert selected == [expected]


@pytest.mark.parametrize(
    "args",
    [
        ["stop", "--foreground"],
        ["run", "--follow"],
        ["service-status", "--yes"],
        ["start", "--dry-run"],
    ],
)
def test_invalid_lifecycle_flags_have_no_effect(
    args: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("invalid arguments must not touch services")

    monkeypatch.setattr("aegisx_launcher.cli.find_project_root", forbidden)
    with pytest.raises(SystemExit) as error:
        main(args)
    assert error.value.code == 2
