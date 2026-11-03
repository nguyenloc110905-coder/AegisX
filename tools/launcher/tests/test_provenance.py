import pytest
from test_credentials import CredentialInstaller

from aegisx_launcher import provenance as module
from aegisx_launcher.cli import main
from aegisx_launcher.installer import InstallError
from aegisx_launcher.state import LauncherState


class Installer(CredentialInstaller):
    def check_provenance(self):
        return True, ("preliminary only",)

    def provenance_status(self):
        return False, ("no consent",)

    def install(self, *, provenance_consent=False, credential_consent=False):
        assert provenance_consent and not credential_consent
        self.install_calls += 1
        if self.fail:
            raise InstallError("native proof failed")

    def disable_provenance(self):
        self.disable_calls += 1


@pytest.mark.parametrize("action", ["enable", "disable"])
def test_explicit_noninteractive_consent_is_required(tmp_path, action):
    installer = Installer(tmp_path)
    manager = module.ProvenanceManager(tmp_path, installer=installer)
    assert getattr(manager, action)(confirmed=False, interactive=False) == 2
    assert installer.install_calls == installer.disable_calls == 0
    assert not (tmp_path / ".env").exists()


@pytest.mark.parametrize("failure", [False, True])
def test_enable_updates_only_provenance_opt_in_or_restores_exact_config(tmp_path, failure):
    env = tmp_path / ".env"
    original = b"# retained\nAEGISX_CREDENTIAL_TELEMETRY=true\nDATABASE_URL=example\n"
    env.write_bytes(original)
    env.chmod(0o640)
    installer = Installer(tmp_path, fail=failure)
    manager = module.ProvenanceManager(tmp_path, installer=installer)
    assert manager.enable(confirmed=True, interactive=False) == (1 if failure else 0)
    assert env.stat().st_mode & 0o777 == 0o640
    if failure:
        assert env.read_bytes() == original
    else:
        assert "AEGISX_EXEC_PROVENANCE=true" in env.read_text()
        assert "AEGISX_CREDENTIAL_TELEMETRY=true" in env.read_text()


def test_disable_keeps_lifecycle_credential_config_and_helper(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "AEGISX_REALTIME_MODE=auto\nAEGISX_CREDENTIAL_TELEMETRY=true\nAEGISX_EXEC_PROVENANCE=true\n"
    )
    installer = Installer(tmp_path)
    manager = module.ProvenanceManager(tmp_path, installer=installer)
    assert manager.disable(confirmed=True, interactive=False) == 0
    assert installer.disable_calls == 1
    assert "AEGISX_EXEC_PROVENANCE=false" in env.read_text()
    assert "AEGISX_REALTIME_MODE=auto" in env.read_text()
    assert "AEGISX_CREDENTIAL_TELEMETRY=true" in env.read_text()


@pytest.mark.parametrize("command", ["provenance-check", "provenance-status"])
def test_read_only_cli_does_not_create_state_or_prompt(tmp_path, monkeypatch, command):
    monkeypatch.setenv("AEGISX_AGENT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr("aegisx_launcher.cli.find_project_root", lambda: tmp_path)
    monkeypatch.setattr(module.ProvenanceManager, command.split("-")[1], lambda self: 0)
    assert main([command]) == 0
    assert not (tmp_path / "state").exists()


def test_running_launcher_prevents_provenance_mutation(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISX_AGENT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr("aegisx_launcher.cli.find_project_root", lambda: tmp_path)
    monkeypatch.setattr(
        module.ProvenanceManager,
        "enable",
        lambda *args, **kwargs: pytest.fail("must hold exclusive launcher lock"),
    )
    with LauncherState.default():
        assert main(["provenance-enable", "--yes"]) == 3


def test_conflicting_environment_override_does_not_change_files(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISX_EXEC_PROVENANCE", "false")
    installer = Installer(tmp_path)
    assert (
        module.ProvenanceManager(tmp_path, installer=installer).enable(
            confirmed=True, interactive=False
        )
        == 1
    )
    assert installer.install_calls == 0
    assert not (tmp_path / ".env").exists()
