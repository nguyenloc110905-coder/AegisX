import os
import subprocess
import sys
from pathlib import Path

import pytest

from aegisx_launcher.commands import CommandResult


class ManagerRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.linger = "no"
        self.allow_linger = True
        self.bus = True
        self.dropins = ""
        self.fragment = ""
        self.expected_fragment = ""
        self.active = "inactive"
        self.fail = ""

    def executable_exists(self, name: str) -> bool:
        return True

    def run(
        self, argv: tuple[str, ...], *, cwd: Path, timeout: float | None = None
    ) -> CommandResult:
        self.calls.append(argv)
        code, out = 0, ""
        if argv[:3] == ("systemctl", "--user", "show"):
            if "--property=Version" in argv:
                code, out = (0, "260") if self.bus else (1, "")
            else:
                out = (
                    f"FragmentPath={self.fragment}\nDropInPaths={self.dropins}\n"
                    f"ActiveState={self.active}\nUnitFileState=enabled\n"
                )
        elif argv == ("systemctl", "--user", "daemon-reload"):
            self.fragment = self.expected_fragment
        elif argv[:3] == ("systemctl", "--user", "enable"):
            self.active = "active"
        elif argv[0] == "loginctl":
            if "show-user" in argv:
                out = self.linger
            elif self.allow_linger:
                self.linger = "yes"
            else:
                code = 1
        if self.fail and self.fail in argv:
            code = 1
        return CommandResult(argv, code, out, "")


def manager(tmp_path: Path, runner: ManagerRunner):
    from aegisx_launcher.service import ServiceManager

    root = tmp_path / "checkout"
    root.mkdir(exist_ok=True)
    (root / ".env.example").touch()
    service = ServiceManager(root, home=tmp_path, runner=runner, python=Path(sys.executable))
    runner.expected_fragment = str(service.unit_path)
    return service


def test_install_requires_consent_then_verifies_linger_and_starts_owned_unit(
    tmp_path: Path,
) -> None:
    runner = ManagerRunner()
    service = manager(tmp_path, runner)
    assert service.install(confirmed=False) == 2
    assert runner.calls == [] and not service.unit_path.exists()
    assert service.install(confirmed=True) == 0
    assert service.unit_path.is_file()
    assert service.unit_path.stat().st_mode & 0o777 == 0o600
    assert runner.linger == "yes"
    assert ("systemctl", "--user", "enable", "--now", "aegisx.service") in runner.calls
    assert not any(call[0] == "sudo" for call in runner.calls)
    assert service.installed()


@pytest.mark.parametrize("problem", ["bus", "linger", "dropins", "foreign", "symlink", "directory"])
def test_failed_preflight_never_adopts_or_starts_unit(tmp_path: Path, problem: str) -> None:
    runner = ManagerRunner()
    service = manager(tmp_path, runner)
    if problem == "bus":
        runner.bus = False
    elif problem == "linger":
        runner.allow_linger = False
    elif problem == "dropins":
        runner.dropins = "/foreign/override.conf"
    else:
        service.unit_path.parent.mkdir(parents=True)
        if problem == "foreign":
            service.unit_path.write_text("[Service]\nExecStart=/foreign\n")
        elif problem == "symlink":
            target = tmp_path / "untouched"
            target.write_text("foreign")
            service.unit_path.symlink_to(target)
        else:
            service.unit_path.mkdir()
    before = service.unit_path.read_bytes() if service.unit_path.is_file() else None
    assert service.install(confirmed=True) == 1
    assert not any("enable" in call or "--now" in call for call in runner.calls)
    assert (service.unit_path.read_bytes() if service.unit_path.is_file() else None) == before


def test_reviewed_systemd_vendor_timeout_dropin_is_compatible(tmp_path: Path) -> None:
    path = Path("/usr/lib/systemd/user/service.d/10-timeout-abort.conf")
    if not path.is_file():
        pytest.skip("host has no reviewed vendor override")
    runner = ManagerRunner()
    runner.dropins = str(path)
    service = manager(tmp_path, runner)
    assert service.install(confirmed=True) == 0
    assert service.start() == 0


def test_failed_enable_is_not_reported_as_success(tmp_path: Path) -> None:
    runner = ManagerRunner()
    runner.fail = "enable"
    service = manager(tmp_path, runner)
    assert service.install(confirmed=True) == 1


def test_stop_disable_uninstall_only_manage_owned_unit_and_preserve_data(tmp_path: Path) -> None:
    runner = ManagerRunner()
    service = manager(tmp_path, runner)
    assert service.install(confirmed=True) == 0
    runner.fragment = str(service.unit_path)
    journal = tmp_path / "outbox.sqlite3"
    journal.write_bytes(b"keep evidence")
    assert service.stop() == 0
    assert service.restart() == 0
    assert service.uninstall(confirmed=False) == 2
    assert service.uninstall(confirmed=True) == 0
    assert not service.unit_path.exists()
    assert journal.read_bytes() == b"keep evidence"
    assert not any("disable-linger" in call for call in runner.calls)
    assert ("systemctl", "--user", "disable", "--now", "aegisx.service") in runner.calls


def test_modified_unit_cannot_be_stopped_by_another_checkout(tmp_path: Path) -> None:
    runner = ManagerRunner()
    service = manager(tmp_path, runner)
    assert service.install(confirmed=True) == 0
    service.unit_path.write_text(service.unit_path.read_text() + "\n# changed\n")
    runner.calls.clear()
    assert service.stop() == 1
    assert service.uninstall(confirmed=True) == 1
    assert not any("stop" in call or "disable" in call for call in runner.calls)


def test_rendered_unit_validates_paths_with_spaces_and_specifiers(tmp_path: Path) -> None:
    from aegisx_launcher.service import ServiceManager

    root = tmp_path / "source %n $HOME spaced"
    root.mkdir()
    unit = tmp_path / "aegisx.service"
    service = ServiceManager(root, home=tmp_path, python=Path(sys.executable))
    unit.write_bytes(service.render())
    result = subprocess.run(  # noqa: S603 - validate an owned fixture unit
        ["/usr/bin/systemd-analyze", "--user", "verify", str(unit)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert b"$$HOME" in unit.read_bytes() and b"%%n" in unit.read_bytes()


def test_no_secret_environment_is_serialized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = ManagerRunner()
    service = manager(tmp_path, runner)
    monkeypatch.setenv("DATABASE_URL", "postgresql://SECRET_PASSWORD@localhost/secret")
    monkeypatch.setenv("AEGISX_DEVICE_TOKEN", "SECRET_TOKEN")
    rendered = service.render()
    assert b"SECRET" not in rendered and b"DATABASE_URL" not in rendered
    assert b"NoNewPrivileges=true" not in rendered
    assert b"User=root" not in rendered
    assert str(os.getuid()).encode() not in rendered  # user manager owns UID, not a root unit
