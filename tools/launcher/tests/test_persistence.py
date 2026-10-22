import shutil
from pathlib import Path

import pytest

from aegisx_launcher.cli import main


def fixture_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "apps/api").mkdir(parents=True)
    (tmp_path / "apps/api/pyproject.toml").write_text("", encoding="utf-8")
    (tmp_path / "compose.yaml").write_text("", encoding="utf-8")
    source = tmp_path / "components/persistence-helper/target/release/aegisx-persistence-helper"
    source.parent.mkdir(parents=True)
    shutil.copyfile("/usr/bin/true", source)
    source.chmod(0o755)
    verifier = source.with_name("aegisx-persistence-verify")
    shutil.copyfile("/usr/bin/true", verifier)
    verifier.chmod(0o755)
    monkeypatch.setenv("AEGISX_PROJECT_ROOT", str(tmp_path))
    return source


def test_cli_preparation_check_needs_no_env_database_or_consent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixture_project(tmp_path, monkeypatch)
    before = sorted(str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*"))
    assert main(("persistence-check",)) == 0
    assert sorted(str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*")) == before
    output = capsys.readouterr().out
    assert "not installation or sandbox acceptance" in output
    assert "root-controlled runtime dependencies" in output


def test_cli_bad_artifact_fails_without_executing_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = fixture_project(tmp_path, monkeypatch)
    marker = tmp_path / "must-not-exist"
    source.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    assert main(("persistence-check",)) == 1
    assert "[failed]" in capsys.readouterr().out
    assert not marker.exists()


def test_cli_preparation_requires_both_native_binaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = fixture_project(tmp_path, monkeypatch)
    source.with_name("aegisx-persistence-verify").unlink()
    assert main(("persistence-check",)) == 1
    output = capsys.readouterr().out
    assert "[failed]" in output and "[ok]" not in output
