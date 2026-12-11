from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
VERIFY = ROOT / "scripts" / "verify_release_version.py"
MIGRATE_TEST_DATABASE = ROOT / "scripts" / "migrate_test_database.py"


def _write_versions(root: Path, *, api: str, agent: str, launcher: str, rust: str) -> None:
    for relative, version in (
        ("apps/api/pyproject.toml", api),
        ("apps/agent/pyproject.toml", agent),
        ("tools/launcher/pyproject.toml", launcher),
    ):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'[project]\nname = "fixture"\nversion = "{version}"\n', encoding="utf-8")
    cargo = root / "components/ebpf-helper/Cargo.toml"
    cargo.parent.mkdir(parents=True, exist_ok=True)
    cargo.write_text(f'[package]\nname = "fixture"\nversion = "{rust}"\n', encoding="utf-8")


def _verify(root: Path, tag: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFY), tag, "--root", str(root)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def _validate_test_database(url: str | None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if url is None:
        env.pop("AEGISX_TEST_POSTGRES_URL", None)
    else:
        env["AEGISX_TEST_POSTGRES_URL"] = url
    return subprocess.run(
        [sys.executable, str(MIGRATE_TEST_DATABASE), "--validate-only"],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def test_release_version_accepts_matching_semver(tmp_path: Path) -> None:
    _write_versions(tmp_path, api="0.1.0", agent="0.1.0", launcher="0.1.0", rust="0.1.0")

    result = _verify(tmp_path, "v0.1.0")

    assert result.returncode == 0, result.stderr
    assert "release version verified: 0.1.0" in result.stdout


def test_release_version_rejects_non_semver_tag(tmp_path: Path) -> None:
    _write_versions(tmp_path, api="0.1.0", agent="0.1.0", launcher="0.1.0", rust="0.1.0")

    result = _verify(tmp_path, "release-0.1.0")

    assert result.returncode != 0
    assert "tag must match vX.Y.Z" in result.stderr


def test_release_version_rejects_any_package_mismatch(tmp_path: Path) -> None:
    _write_versions(tmp_path, api="0.1.0", agent="0.1.0", launcher="0.2.0", rust="0.1.0")

    result = _verify(tmp_path, "v0.1.0")

    assert result.returncode != 0
    assert "tools/launcher/pyproject.toml=0.2.0" in result.stderr


def test_test_database_migration_requires_explicit_url() -> None:
    result = _validate_test_database(None)

    assert result.returncode != 0
    assert "AEGISX_TEST_POSTGRES_URL is required" in result.stderr


def test_test_database_migration_rejects_development_database() -> None:
    result = _validate_test_database(
        "postgresql+asyncpg://aegisx:aegisx_dev_only@localhost:5432/aegisx"
    )

    assert result.returncode != 0
    assert "refusing non-test database" in result.stderr


def test_test_database_migration_accepts_dedicated_database() -> None:
    result = _validate_test_database(
        "postgresql+asyncpg://aegisx_ci:test@localhost:5432/aegisx_ci_test"
    )

    assert result.returncode == 0, result.stderr
    assert "dedicated test database verified" in result.stdout


def test_ci_workflow_has_read_only_permissions_and_safe_triggers() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

    assert "pull_request_target" not in workflow
    assert "contents: read" in workflow
    assert "persist-credentials: false" in workflow
    assert "workflow_call:" in workflow
    assert "AEGISX_TEST_POSTGRES_URL" in workflow
    assert "DATABASE_URL" not in workflow
    assert "migrate_test_database.py" in workflow
    assert "pytest apps/api/tests" in workflow
    assert "cargo clippy" in workflow
    assert "cargo test" in workflow


def test_release_waits_for_ci_and_limits_write_permission() -> None:
    workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")

    assert 'tags: ["v*.*.*"]' in workflow
    assert "uses: ./.github/workflows/ci.yml" in workflow
    assert "needs: verify" in workflow
    assert workflow.count("contents: write") == 1
    assert "verify_release_version.py" in workflow
    assert "SHA256SUMS" in workflow
    assert "generate_release_notes: true" in workflow


def test_external_actions_are_pinned_to_full_commit_sha() -> None:
    workflow_text = "\n".join(
        (ROOT / path).read_text(encoding="utf-8")
        for path in (".github/workflows/ci.yml", ".github/workflows/release.yml")
    )
    action_lines = [line.strip() for line in workflow_text.splitlines() if "uses:" in line]

    for line in action_lines:
        if "uses: ./" in line:
            continue
        reference = line.split("uses:", 1)[1].strip().split()[0]
        assert "@" in reference, line
        revision = reference.rsplit("@", 1)[1]
        assert len(revision) == 40, line
        assert all(character in "0123456789abcdef" for character in revision.lower()), line
