import hashlib
import os
import shutil
import struct
import subprocess
import time
from pathlib import Path

import pytest

from aegisx_launcher import persistence_installer
from aegisx_launcher.persistence_installer import (
    ArtifactInspection,
    PersistenceInstallError,
    inspect_artifact,
    inspect_runtime,
    render_units,
)


def executable_fixture(tmp_path: Path) -> Path:
    path = tmp_path / "collector"
    shutil.copyfile("/usr/bin/true", path)
    path.chmod(0o755)
    return path


def test_inspection_returns_digest_and_elf_dependencies_without_execution(tmp_path: Path) -> None:
    path = executable_fixture(tmp_path)
    result = inspect_artifact(path)
    assert result.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert result.interpreter == "/lib64/ld-linux-x86-64.so.2"
    assert result.needed == ("libc.so.6",)


def test_runtime_dependency_closure_is_trusted_and_fingerprinted(tmp_path: Path) -> None:
    dependencies = inspect_runtime(inspect_artifact(executable_fixture(tmp_path)))
    assert {dependency.path.name for dependency in dependencies} >= {"libc.so.6"}
    assert any("ld-linux" in dependency.path.name for dependency in dependencies)
    for dependency in dependencies:
        assert dependency.path.stat().st_uid == 0
        assert dependency.sha256 == hashlib.sha256(dependency.path.read_bytes()).hexdigest()


def test_hostile_loader_environment_cannot_replace_metadata_tool(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = executable_fixture(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("LD_PRELOAD", str(tmp_path / "missing.so"))
    monkeypatch.setenv("LD_LIBRARY_PATH", str(tmp_path))
    assert inspect_artifact(path).needed == ("libc.so.6",)
    assert inspect_runtime(inspect_artifact(path))


@pytest.mark.parametrize("kind", ["architecture", "interpreter", "runpath"])
def test_unsupported_elf_loader_configuration_is_rejected(tmp_path: Path, kind: str) -> None:
    path = executable_fixture(tmp_path)
    data = bytearray(path.read_bytes())
    if kind == "architecture":
        struct.pack_into("<H", data, 18, 183)  # AArch64, not native x86_64.
    elif kind == "interpreter":
        data = data.replace(b"/lib64/ld-linux-x86-64.so.2", b"/tmp/x/ld-linux-x86-64.so.2")
    else:
        phoff = struct.unpack_from("<Q", data, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 54)
        found = False
        for index in range(phnum):
            header = phoff + index * phentsize
            if struct.unpack_from("<I", data, header)[0] != 2:  # PT_DYNAMIC
                continue
            offset = struct.unpack_from("<Q", data, header + 8)[0]
            length = struct.unpack_from("<Q", data, header + 32)[0]
            for item in range(offset, offset + length, 16):
                if struct.unpack_from("<Q", data, item)[0] == 1:  # DT_NEEDED
                    struct.pack_into("<Q", data, item, 29)  # DT_RUNPATH
                    found = True
                    break
        assert found
    path.write_bytes(data)
    with pytest.raises(PersistenceInstallError):
        inspect_artifact(path)


def test_artifact_changed_during_metadata_read_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = executable_fixture(tmp_path)
    original = persistence_installer._read_metadata

    def read_then_change(descriptor: int) -> str:
        result = original(descriptor)
        with path.open("ab") as output:
            output.write(b"changed")
        return result

    monkeypatch.setattr(persistence_installer, "_read_metadata", read_then_change)
    with pytest.raises(PersistenceInstallError, match="changed"):
        inspect_artifact(path)


def test_wrong_owner_or_file_capabilities_are_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = executable_fixture(tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr(persistence_installer.os, "getuid", lambda: path.stat().st_uid + 1)
        with pytest.raises(PersistenceInstallError, match="ownership"):
            inspect_artifact(path)
    monkeypatch.setattr(persistence_installer.os, "getxattr", lambda *_args: b"capability")
    with pytest.raises(PersistenceInstallError, match="capabilities"):
        inspect_artifact(path)


def test_oversize_artifact_is_rejected_before_content_read(tmp_path: Path) -> None:
    path = executable_fixture(tmp_path)
    with path.open("ab") as output:
        output.truncate(64 * 1024 * 1024 + 1)
    with pytest.raises(PersistenceInstallError, match="size"):
        inspect_artifact(path)


def test_metadata_output_limit_and_timeout_terminate_owned_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with monkeypatch.context() as patch:
        patch.setattr(persistence_installer, "_MAX_METADATA_BYTES", 10)
        with pytest.raises(PersistenceInstallError, match="bound"):
            inspect_artifact(executable_fixture(tmp_path))
    started = time.monotonic()
    with pytest.raises(PersistenceInstallError, match="timed out"):
        persistence_installer._tool_output(Path("/usr/bin/sleep"), ("6",))
    assert 4.5 <= time.monotonic() - started < 6


def test_unresolved_dependency_cannot_be_treated_as_safe() -> None:
    artifact = ArtifactInspection("0" * 64, "/lib64/ld-linux-x86-64.so.2", ("../../tmp/lib.so",))
    with pytest.raises(PersistenceInstallError, match="unresolved"):
        inspect_runtime(artifact)


def test_user_writable_dependency_path_is_rejected(tmp_path: Path) -> None:
    library = executable_fixture(tmp_path)
    with pytest.raises(PersistenceInstallError, match="root controlled"):
        persistence_installer._trusted_host_path(library)


@pytest.mark.parametrize("malformed", ["bad\nname", "libc.so.6]trailing", "bad\rname"])
def test_malformed_dependency_cannot_be_silently_omitted(malformed: str) -> None:
    metadata = (
        "Class: ELF64\nData: 2's complement, little endian\n"
        "Machine: Advanced Micro Devices X86-64\nType: DYN (PIE)\n"
        "Program Headers:\n"
        "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n"
        "0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n"
        f"0x0000000000000001 (NEEDED) Shared library: [{malformed}]\n"
    )
    with pytest.raises(PersistenceInstallError):
        persistence_installer._parse_metadata(metadata)


def test_real_elf_with_valid_and_multiline_needed_is_rejected(tmp_path: Path) -> None:
    path = executable_fixture(tmp_path)
    data = bytearray(path.read_bytes())
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    loads: list[tuple[int, int, int]] = []
    dynamic = (0, 0)
    for index in range(phnum):
        header = phoff + index * phentsize
        kind = struct.unpack_from("<I", data, header)[0]
        offset, address = struct.unpack_from("<QQ", data, header + 8)
        length = struct.unpack_from("<Q", data, header + 32)[0]
        if kind == 1:
            loads.append((offset, address, length))
        elif kind == 2:
            dynamic = (offset, length)
    tags = {
        struct.unpack_from("<Q", data, item)[0]: (item, struct.unpack_from("<Q", data, item + 8)[0])
        for item in range(dynamic[0], sum(dynamic), 16)
    }
    string_address = tags[5][1]  # DT_STRTAB
    string_offset = next(
        offset + string_address - address
        for offset, address, length in loads
        if address <= string_address < address + length
    )
    symbol_offset = data.index(b"__libc_start_main\0", string_offset)
    name_offset = symbol_offset - string_offset
    assert 0 <= name_offset < tags[10][1]  # DT_STRSZ
    data[symbol_offset + 6] = ord("\n")
    # Turn DT_DEBUG into a second dependency, leaving the real libc dependency
    # intact. Older parsing silently dropped just this malformed extra entry.
    struct.pack_into("<QQ", data, tags[21][0], 1, name_offset)
    path.write_bytes(data)
    with pytest.raises(PersistenceInstallError, match="malformed ELF dependency"):
        inspect_artifact(path)


def test_device_artifact_is_rejected_before_a_readable_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = os.open
    readable_opens: list[str] = []

    def record_open(path: str | Path, flags: int, *args: int, **kwargs: int) -> int:
        if not flags & os.O_PATH:
            readable_opens.append(str(path))
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(persistence_installer.os, "open", record_open)
    with pytest.raises(PersistenceInstallError):
        inspect_artifact(Path("/dev/null"))
    assert readable_opens == []


@pytest.mark.parametrize("kind", ["relative", "symlink", "directory", "writable", "setuid", "fifo"])
def test_unsafe_artifacts_are_rejected(tmp_path: Path, kind: str) -> None:
    path = executable_fixture(tmp_path)
    if kind == "relative":
        path = Path("collector")
    elif kind == "symlink":
        link = tmp_path / "link"
        link.symlink_to(path)
        path = link
    elif kind == "directory":
        path.unlink()
        path.mkdir()
    elif kind == "fifo":
        path.unlink()
        os.mkfifo(path)
    else:
        path.chmod(0o777 if kind == "writable" else 0o4755)
    with pytest.raises(PersistenceInstallError):
        inspect_artifact(path)


def test_script_artifact_is_never_executed(tmp_path: Path) -> None:
    marker = tmp_path / "must-not-exist"
    path = tmp_path / "collector"
    path.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    path.chmod(0o755)
    with pytest.raises(PersistenceInstallError):
        inspect_artifact(path)
    assert not marker.exists()


@pytest.mark.parametrize("uid", [0, -1, True, 2**32 - 1, "1000\nExecStart=/bin/sh"])
def test_unit_preparation_rejects_invalid_or_injected_identity(uid: object) -> None:
    with pytest.raises(PersistenceInstallError):
        render_units(uid)  # type: ignore[arg-type]


def test_units_pass_installed_systemd_parser(tmp_path: Path) -> None:
    units = render_units(1000)
    assert set(units) == {"aegisx-persistence.socket", "aegisx-persistence@.service"}
    for name, content in units.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    # verify parses the real artifact. A missing undeployed ExecStart binary is
    # explicitly ignored by this syntax-only check, not called host acceptance.
    result = subprocess.run(  # noqa: S603
        (
            "/usr/bin/systemd-analyze",
            "verify",
            "--man=no",
            str(tmp_path / "aegisx-persistence.socket"),
            str(tmp_path / "aegisx-persistence@.service"),
        ),
        capture_output=True,
        text=True,
        check=False,
        env={
            "PATH": "/usr/bin:/bin",
            "SYSTEMD_LOG_LEVEL": "warning",
            "SYSTEMD_UNIT_PATH": f"{tmp_path}:/usr/lib/systemd/system",
        },
    )
    diagnostics = result.stderr.splitlines()
    assert all("is not executable: No such file or directory" in line for line in diagnostics), (
        result.stderr
    )
    assert result.returncode in {0, 1}
