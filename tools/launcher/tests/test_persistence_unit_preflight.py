import os
import shutil
import subprocess
import sys
from pathlib import Path

from aegisx_launcher import persistence_unit_policy as policy


def test_unknown_overrides_are_rejected_before_any_file_open() -> None:
    import pytest

    for paths in [("/untrusted/override.conf",), (policy._OVERRIDE, policy._OVERRIDE)]:
        with pytest.raises(ValueError):
            policy.validate_installed_overrides(paths)
    policy.validate_installed_overrides(())


def test_literal_override_preflight_uses_owned_rootless_fixture(tmp_path: Path) -> None:
    root = tmp_path / "root"
    directory = root / "usr/lib/systemd/system/service.d"
    directory.mkdir(parents=True)
    (root / "proc").mkdir()
    source = (
        Path(__file__).resolve().parents[3]
        / "components/persistence-helper/tests/fixtures/10-timeout-abort.conf"
    )
    target = directory / "10-timeout-abort.conf"
    shutil.copyfile(source, target)
    target.chmod(0o644)
    program = """
import os, sys
from aegisx_launcher.persistence_unit_policy import validate_installed_overrides
os.chroot(sys.argv[1]); os.chdir('/')
path = '/usr/lib/systemd/system/service.d/10-timeout-abort.conf'
validate_installed_overrides((path,))
os.chmod(path, 0o666)
try: validate_installed_overrides((path,))
except ValueError: pass
else: raise AssertionError('writable override accepted')
os.chmod(path, 0o644)
os.rename(path, '/owned.conf'); os.symlink('/owned.conf', path)
try: validate_installed_overrides((path,))
except ValueError: pass
else: raise AssertionError('symlink accepted')
os.unlink(path); os.rename('/owned.conf', path)
with open(path, 'ab') as stream: stream.write(b'changed')
try: validate_installed_overrides((path,))
except ValueError: pass
else: raise AssertionError('changed hash accepted')
os._exit(0)
"""
    # User-namespace root is not host root; no installed path is changed.
    result = subprocess.run(  # noqa: S603
        [
            "/usr/bin/unshare",
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            f"--mount-proc={root / 'proc'}",
            sys.executable,
            "-c",
            program,
            str(root),
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert result.returncode == 0, result.stderr
