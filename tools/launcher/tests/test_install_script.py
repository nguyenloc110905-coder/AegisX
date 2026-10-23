import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts/install-aegisx"


@pytest.mark.parametrize(
    "args,consent,want,service",
    [
        (["--yes"], "", 0, True),
        ([], "y\n", 0, True),
        ([], "n\n", 2, False),
        (["--no-service"], "", 0, False),
        (["--bogus"], "", 2, False),
        (["--help"], "", 0, False),
    ],
)
def test_installer_executes_informed_background_or_optout(
    tmp_path: Path,
    args: list[str],
    consent: str,
    want: int,
    service: bool,
) -> None:
    binaries = tmp_path / "bin"
    binaries.mkdir()
    log = tmp_path / "commands"
    for name, body in {
        "uv": 'printf "uv %s\\n" "$*" >> "$COMMAND_LOG"\n'
        'if [ "$*" = "tool dir --bin" ]; then dirname "$0"; fi\n',
        "aegisx": 'printf "aegisx %s\\n" "$*" >> "$COMMAND_LOG"\nexit "${SERVICE_EXIT:-0}"\n',
        "uname": 'printf "unsupported-test-host\\n"\n',
    }.items():
        file = binaries / name
        file.write_text("#!/bin/sh\n" + body)
        file.chmod(0o755)
    result = subprocess.run(  # noqa: S603 - owned tool doubles, fixed installer
        ["/bin/sh", str(SCRIPT), *args],
        input=consent,
        text=True,
        capture_output=True,
        check=False,
        env={**os.environ, "PATH": f"{binaries}:/usr/bin:/bin", "COMMAND_LOG": str(log)},
    )
    assert result.returncode == want, result.stdout + result.stderr
    commands = log.read_text() if log.exists() else ""
    assert ("aegisx service-install --yes" in commands) == service
    if want == 2 or args == ["--help"]:
        assert not commands
    if service:
        assert "background" in result.stdout.lower() and "linger" in result.stdout.lower()


def test_service_install_failure_is_not_overall_install_success(tmp_path: Path) -> None:
    binaries = tmp_path / "bin"
    binaries.mkdir()
    for name, body in {
        "uv": 'if [ "$*" = "tool dir --bin" ]; then dirname "$0"; fi\n',
        "aegisx": "exit 1\n",
        "uname": "echo test\n",
    }.items():
        path = binaries / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)
    result = subprocess.run(  # noqa: S603 - owned tool doubles, fixed installer
        ["/bin/sh", str(SCRIPT), "--yes"],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PATH": f"{binaries}:/usr/bin:/bin"},
    )
    assert result.returncode != 0
    assert "not" in (result.stdout + result.stderr).lower()


def test_installer_finds_uv_tool_outside_path(tmp_path: Path) -> None:
    binaries = tmp_path / "bin"
    tools = tmp_path / "custom tools"
    binaries.mkdir()
    tools.mkdir()
    marker = tmp_path / "service-requested"
    for path, body in {
        binaries
        / "uv": 'if [ "$*" = "tool dir --bin" ]; then printf "%s\\n" "$UV_TOOL_BIN_DIR"; fi\n',
        binaries / "uname": "echo test\n",
        tools / "aegisx": 'printf "%s\\n" "$*" > "$SERVICE_MARKER"\n',
    }.items():
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)
    result = subprocess.run(  # noqa: S603 - owned tool doubles
        ["/bin/sh", str(SCRIPT), "--yes"],
        capture_output=True,
        text=True,
        check=False,
        env={
            **os.environ,
            "PATH": f"{binaries}:/usr/bin:/bin",
            "UV_TOOL_BIN_DIR": str(tools),
            "SERVICE_MARKER": str(marker),
        },
    )
    assert result.returncode == 0, result.stderr
    assert marker.read_text().strip() == "service-install --yes"
