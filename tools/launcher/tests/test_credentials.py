import json
from pathlib import Path

import pytest
from test_realtime import FakeInstaller

from aegisx_launcher.cli import main
from aegisx_launcher.credentials import CredentialManager
from aegisx_launcher.installer import InstallError
from aegisx_launcher.state import LauncherState


class CredentialInstaller(FakeInstaller):
    def __init__(self, root: Path, *, fail: bool = False) -> None:
        super().__init__()
        from aegisx_launcher.installer import default_layout

        self.layout = default_layout(root)
        self.fail = fail

    def check_credentials(self):
        return True, ("preliminary checks only; native proof required",)

    def credential_status(self):
        return False, ("credential consent absent",)

    def install(self, *, credential_consent=False):
        assert credential_consent is True
        self.install_calls += 1
        if self.fail:
            raise InstallError("native credential proof failed")


def test_credentials_require_explicit_confirmation_without_writes(tmp_path: Path) -> None:
    installer = CredentialInstaller(tmp_path)
    manager = CredentialManager(tmp_path, installer=installer)
    assert manager.enable(confirmed=False, interactive=False) == 2
    assert manager.disable(confirmed=False, interactive=False) == 2
    assert installer.install_calls == 0
    assert not (tmp_path / ".env").exists()


def test_failed_proof_restores_exact_configuration(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    original = b"# Preserve comment\nAEGISX_REALTIME_MODE=auto\nDATABASE_URL=example\n"
    env.write_bytes(original)
    installer = CredentialInstaller(tmp_path, fail=True)
    manager = CredentialManager(tmp_path, installer=installer)
    assert manager.enable(confirmed=True, interactive=False) == 1
    assert env.read_bytes() == original
    assert installer.install_calls == 1


def test_read_commands_do_not_install_start_services_or_write_configuration(tmp_path: Path) -> None:
    installer = CredentialInstaller(tmp_path)
    manager = CredentialManager(tmp_path, installer=installer)
    assert manager.check() == 0
    assert manager.status() == 1
    assert installer.install_calls == 0
    assert not (tmp_path / ".env").exists()


def test_disable_preserves_everything_except_credential_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGISX_AGENT_STATE_DIR", str(tmp_path / "state"))
    installer = CredentialInstaller(tmp_path)
    installer.layout.receipt.parent.mkdir()
    installer.layout.receipt.write_text("lifecycle receipt")
    installer.layout.credential_receipt.write_text(json.dumps({"feature": "credential_changes"}))
    journal = installer.layout.receipt.parent / "outbox.sqlite3"
    journal.write_bytes(b"evidence")
    env = tmp_path / ".env"
    env.write_text("AEGISX_REALTIME_MODE=auto\nAEGISX_CREDENTIAL_TELEMETRY=true\n")
    assert (
        CredentialManager(tmp_path, installer=installer).disable(confirmed=True, interactive=False)
        == 0
    )
    assert not installer.layout.credential_receipt.exists()
    assert installer.layout.receipt.read_text() == "lifecycle receipt"
    assert journal.read_bytes() == b"evidence"
    assert installer.disable_calls == 0
    assert "AEGISX_REALTIME_MODE=auto" in env.read_text()
    assert "AEGISX_CREDENTIAL_TELEMETRY=false" in env.read_text()


def test_active_launcher_lock_refuses_credential_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGISX_AGENT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr("aegisx_launcher.cli.find_project_root", lambda: tmp_path)
    monkeypatch.setattr(
        CredentialManager,
        "enable",
        lambda *args, **kwargs: pytest.fail("active service must prevent installation"),
    )
    with LauncherState.default():
        assert main(["credentials-enable", "--yes"]) == 3


@pytest.mark.parametrize("command", ["credentials-check", "credentials-status"])
def test_read_only_cli_does_not_acquire_or_create_launcher_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    monkeypatch.setenv("AEGISX_AGENT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr("aegisx_launcher.cli.find_project_root", lambda: tmp_path)
    monkeypatch.setattr(CredentialManager, command.split("-")[1], lambda self: 0)
    assert main([command]) == 0
    assert not (tmp_path / "state").exists()
