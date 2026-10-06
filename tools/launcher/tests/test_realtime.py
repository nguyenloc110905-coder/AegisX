from pathlib import Path

import pytest

from aegisx_launcher.realtime import RealtimeManager


class FakeInstaller:
    def __init__(self, *, installed: bool = False) -> None:
        self.installed = installed
        self.install_calls = 0
        self.disable_calls = 0

    def check(self) -> tuple[bool, tuple[str, ...]]:
        return True, ("platform supported",)

    def status(self) -> tuple[bool, tuple[str, ...]]:
        return self.installed, (("enhanced realtime enabled",) if self.installed else ("polling",))

    def install(self) -> None:
        self.install_calls += 1
        self.installed = True

    def disable(self) -> None:
        self.disable_calls += 1
        self.installed = False


def test_read_only_commands_do_not_mutate_or_prompt(tmp_path: Path) -> None:
    installer = FakeInstaller()
    manager = RealtimeManager(
        tmp_path,
        installer=installer,
        input_fn=lambda _prompt: pytest.fail("read-only commands must not prompt"),
    )

    assert manager.check() == 0
    assert manager.status() == 1
    assert installer.install_calls == installer.disable_calls == 0


@pytest.mark.parametrize("answer", ["", "2", "q", "cancel"])
def test_enable_has_no_default_and_polling_or_cancel_do_not_mutate(
    tmp_path: Path, answer: str
) -> None:
    installer = FakeInstaller()
    manager = RealtimeManager(tmp_path, installer=installer, input_fn=lambda _prompt: answer)

    assert manager.enable(confirmed=False, interactive=True) == (2 if answer == "" else 0)
    assert installer.install_calls == 0


def test_interactive_enable_requires_explicit_enhanced_choice(tmp_path: Path) -> None:
    installer = FakeInstaller()
    manager = RealtimeManager(tmp_path, installer=installer, input_fn=lambda _prompt: "1")

    assert manager.enable(confirmed=False, interactive=True) == 0
    assert installer.install_calls == 1
    assert "AEGISX_REALTIME_MODE=auto" in (tmp_path / ".env").read_text(encoding="utf-8")


def test_noninteractive_enable_and_disable_require_yes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    installer = FakeInstaller(installed=True)
    manager = RealtimeManager(tmp_path, installer=installer)
    state = tmp_path / "state"
    state.mkdir()
    baseline = state / "process-state.json"
    baseline.write_text("old polling baseline", encoding="utf-8")
    monkeypatch.setenv("AEGISX_AGENT_STATE_DIR", str(state))

    assert manager.enable(confirmed=False, interactive=False) == 2
    assert manager.disable(confirmed=False, interactive=False) == 2
    assert installer.install_calls == installer.disable_calls == 0

    assert manager.enable(confirmed=True, interactive=False) == 0
    assert manager.disable(confirmed=True, interactive=False) == 0
    assert installer.install_calls == installer.disable_calls == 1
    assert "AEGISX_REALTIME_MODE=off" in (tmp_path / ".env").read_text(encoding="utf-8")
    assert not baseline.exists()


def test_first_env_creation_preserves_template_settings(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text("DATABASE_URL=postgresql://example\n", encoding="utf-8")
    installer = FakeInstaller()
    manager = RealtimeManager(tmp_path, installer=installer)

    assert manager.enable(confirmed=True, interactive=False) == 0

    environment = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "DATABASE_URL=postgresql://example" in environment
    assert "AEGISX_REALTIME_MODE=auto" in environment


def test_interactive_disable_requires_exact_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGISX_AGENT_STATE_DIR", str(tmp_path / "state"))
    installer = FakeInstaller(installed=True)
    declined = RealtimeManager(tmp_path, installer=installer, input_fn=lambda _prompt: "no")
    assert declined.disable(confirmed=False, interactive=True) == 0
    assert installer.disable_calls == 0

    accepted = RealtimeManager(tmp_path, installer=installer, input_fn=lambda _prompt: "disable")
    assert accepted.disable(confirmed=False, interactive=True) == 0
    assert installer.disable_calls == 1
