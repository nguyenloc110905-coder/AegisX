import hashlib
import json
from collections.abc import Callable
from pathlib import Path

import pytest

from aegisx_launcher.commands import CommandResult, CommandRunner
from aegisx_launcher.installer import InstallError, InstallLayout, RealtimeInstaller


class FakeRunner:
    def __init__(self, handler: Callable[[tuple[str, ...]], tuple[int, str, str]]) -> None:
        self.handler = handler
        self.calls: list[tuple[str, ...]] = []

    def executable_exists(self, executable: str) -> bool:
        return executable in {"getcap", "install", "mkdir", "mv", "rm", "setcap", "sha256sum"}

    def run(
        self, argv: tuple[str, ...], *, cwd: Path, timeout: float | None = None
    ) -> CommandResult:
        self.calls.append(argv)
        code, stdout, stderr = self.handler(argv)
        return CommandResult(argv, code, stdout, stderr)


def _layout(tmp_path: Path) -> InstallLayout:
    source = tmp_path / "build" / "aegisx-ebpf-helper"
    source.parent.mkdir()
    source.write_bytes(b"trusted helper")
    source.chmod(0o755)
    proof = tmp_path / "test-helper.sh"
    proof.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    proof.chmod(0o755)
    return InstallLayout(
        source=source,
        target=tmp_path / "prefix" / "aegisx-ebpf-helper",
        receipt=tmp_path / "state" / "realtime-consent.json",
        proof=proof,
    )


@pytest.mark.parametrize("kind", ["relative", "symlink", "directory", "world-writable"])
def test_source_validation_rejects_unsafe_paths(tmp_path: Path, kind: str) -> None:
    layout = _layout(tmp_path)
    if kind == "relative":
        layout = InstallLayout(Path("relative"), layout.target, layout.receipt, layout.proof)
    elif kind == "symlink":
        link = tmp_path / "helper-link"
        link.symlink_to(layout.source)
        layout = InstallLayout(link, layout.target, layout.receipt, layout.proof)
    elif kind == "directory":
        layout.source.unlink()
        layout.source.mkdir()
    else:
        layout.source.chmod(0o777)

    installer = RealtimeInstaller(tmp_path, layout=layout, runner=FakeRunner(lambda _: (0, "", "")))

    with pytest.raises(InstallError):
        installer.install()


def test_source_validation_rejects_wrong_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = _layout(tmp_path)
    monkeypatch.setattr(
        "aegisx_launcher.installer.os.getuid", lambda: layout.source.stat().st_uid + 1
    )
    installer = RealtimeInstaller(tmp_path, layout=layout, runner=FakeRunner(lambda _: (0, "", "")))

    with pytest.raises(InstallError, match="owned"):
        installer.install()


def test_install_rejects_hash_change_and_rolls_back_staging(tmp_path: Path) -> None:
    layout = _layout(tmp_path)
    wrong_hash = "0" * 64

    def handler(argv: tuple[str, ...]) -> tuple[int, str, str]:
        if "sha256sum" in argv:
            return 0, f"{wrong_hash}  {layout.staging}\n", ""
        return 0, "", ""

    runner = FakeRunner(handler)
    installer = RealtimeInstaller(tmp_path, layout=layout, runner=runner, elevated_prefix=())

    with pytest.raises(InstallError, match="hash changed"):
        installer.install()

    assert ("rm", "-f", str(layout.staging)) in runner.calls
    assert not layout.receipt.exists()


@pytest.mark.parametrize(
    ("failure_command", "message"),
    [("setcap", "capability"), ("proof", "attach self-test")],
)
def test_failed_capability_or_attach_proof_rolls_back(
    tmp_path: Path, failure_command: str, message: str
) -> None:
    layout = _layout(tmp_path)
    digest = hashlib.sha256(layout.source.read_bytes()).hexdigest()

    def handler(argv: tuple[str, ...]) -> tuple[int, str, str]:
        if argv[0] == "sha256sum":
            return 0, f"{digest}  {layout.staging}\n", ""
        if argv[0] == "getcap":
            return 0, f"{layout.staging} cap_bpf,cap_perfmon=ep\n", ""
        if failure_command == "setcap" and argv[0] == "setcap":
            return 1, "", "not supported"
        if failure_command == "proof" and argv[0] == str(layout.proof):
            return 1, "", "load denied"
        return 0, "", ""

    runner = FakeRunner(handler)
    installer = RealtimeInstaller(tmp_path, layout=layout, runner=runner, elevated_prefix=())

    with pytest.raises(InstallError, match=message):
        installer.install()

    assert ("rm", "-f", str(layout.staging)) in runner.calls
    assert not layout.receipt.exists()


def test_cap_sys_admin_is_never_accepted(tmp_path: Path) -> None:
    layout = _layout(tmp_path)
    digest = hashlib.sha256(layout.source.read_bytes()).hexdigest()

    def handler(argv: tuple[str, ...]) -> tuple[int, str, str]:
        if argv[0] == "sha256sum":
            return 0, f"{digest}  {layout.staging}\n", ""
        if argv[0] == "getcap":
            return 0, f"{layout.staging} cap_bpf,cap_perfmon,cap_sys_admin=ep\n", ""
        return 0, "", ""

    installer = RealtimeInstaller(
        tmp_path, layout=layout, runner=FakeRunner(handler), elevated_prefix=()
    )
    with pytest.raises(InstallError, match="CAP_SYS_ADMIN"):
        installer.install()


def test_success_writes_compatible_receipt_and_disable_targets_only_realtime_files(
    tmp_path: Path,
) -> None:
    layout = _layout(tmp_path)
    digest = hashlib.sha256(layout.source.read_bytes()).hexdigest()

    def handler(argv: tuple[str, ...]) -> tuple[int, str, str]:
        if argv[0] == "sha256sum":
            return 0, f"{digest}  {layout.staging}\n", ""
        if argv[0] == "getcap":
            return 0, f"{layout.staging} cap_bpf,cap_perfmon=ep\n", ""
        return 0, "", ""

    runner = FakeRunner(handler)
    installer = RealtimeInstaller(tmp_path, layout=layout, runner=runner, elevated_prefix=())
    installer.install()

    receipt = json.loads(layout.receipt.read_text(encoding="utf-8"))
    assert receipt["version"] == 1
    assert receipt["helper_path"] == str(layout.target)
    assert receipt["helper_sha256"] == digest
    assert receipt["consented_at"].endswith("+00:00")

    layout.target.parent.mkdir(parents=True, exist_ok=True)
    layout.target.write_bytes(layout.source.read_bytes())

    evidence = layout.receipt.parent / "outbox.sqlite3"
    credentials = layout.receipt.parent / "credentials.json"
    evidence.write_bytes(b"evidence")
    credentials.write_text("secret", encoding="utf-8")
    installer.disable()

    assert evidence.read_bytes() == b"evidence"
    assert credentials.read_text(encoding="utf-8") == "secret"
    assert not layout.receipt.exists()
    assert runner.calls[-2:] == [
        ("setcap", "-r", str(layout.target)),
        (
            "rm",
            "-f",
            str(layout.target),
            str(layout.staging),
            str(layout.backup),
        ),
    ]


def test_missing_capability_tools_fail_before_mutation(tmp_path: Path) -> None:
    layout = _layout(tmp_path)
    runner = FakeRunner(lambda _: (0, "", ""))
    runner.executable_exists = lambda executable: executable != "setcap"  # type: ignore[method-assign]
    installer = RealtimeInstaller(tmp_path, layout=layout, runner=runner, elevated_prefix=())

    with pytest.raises(InstallError, match="setcap"):
        installer.install()
    assert runner.calls == []


def test_failure_after_activation_restores_previous_binary_and_receipt(tmp_path: Path) -> None:
    layout = _layout(tmp_path)
    layout.target.parent.mkdir(parents=True)
    layout.target.write_bytes(b"previous helper")
    layout.receipt.parent.mkdir(parents=True)
    old_receipt = b'{"old":"receipt"}'
    layout.receipt.write_bytes(old_receipt)
    digest = hashlib.sha256(layout.source.read_bytes()).hexdigest()
    active_hash_calls = 0

    def handler(argv: tuple[str, ...]) -> tuple[int, str, str]:
        nonlocal active_hash_calls
        if argv[0] == "sha256sum":
            if argv[-1] == str(layout.target):
                active_hash_calls += 1
                return 0, f"{'0' * 64}  {layout.target}\n", ""
            return 0, f"{digest}  {layout.staging}\n", ""
        if argv[0] == "getcap":
            return 0, f"{argv[-1]} cap_bpf,cap_perfmon=ep\n", ""
        return 0, "", ""

    runner = FakeRunner(handler)
    installer = RealtimeInstaller(tmp_path, layout=layout, runner=runner, elevated_prefix=())

    with pytest.raises(InstallError, match="active helper hash"):
        installer.install()

    assert active_hash_calls == 1
    assert ("mv", str(layout.backup), str(layout.target)) in runner.calls
    assert layout.receipt.read_bytes() == old_receipt


def test_activation_failure_after_backup_restores_previous_helper(tmp_path: Path) -> None:
    layout = _layout(tmp_path)
    layout.target.parent.mkdir(parents=True)
    layout.target.write_bytes(b"previous helper")
    digest = hashlib.sha256(layout.source.read_bytes()).hexdigest()
    activation_attempted = False

    def handler(argv: tuple[str, ...]) -> tuple[int, str, str]:
        nonlocal activation_attempted
        if argv[0] == "sha256sum":
            return 0, f"{digest}  {argv[-1]}\n", ""
        if argv[0] == "getcap":
            return 0, f"{argv[-1]} cap_bpf,cap_perfmon=ep\n", ""
        if argv == ("mv", str(layout.staging), str(layout.target)):
            activation_attempted = True
            return 1, "", "activation denied"
        return 0, "", ""

    runner = FakeRunner(handler)
    installer = RealtimeInstaller(tmp_path, layout=layout, runner=runner, elevated_prefix=())

    with pytest.raises(InstallError, match="helper activation"):
        installer.install()

    assert activation_attempted
    assert ("mv", str(layout.backup), str(layout.target)) in runner.calls


def test_failure_after_receipt_replace_restores_previous_receipt(tmp_path: Path) -> None:
    layout = _layout(tmp_path)
    layout.target.parent.mkdir(parents=True)
    layout.target.write_bytes(b"previous helper")
    layout.receipt.parent.mkdir(parents=True)
    previous_receipt = b'{"previous":true}'
    layout.receipt.write_bytes(previous_receipt)
    digest = hashlib.sha256(layout.source.read_bytes()).hexdigest()

    def handler(argv: tuple[str, ...]) -> tuple[int, str, str]:
        if argv[0] == "sha256sum":
            return 0, f"{digest}  {argv[-1]}\n", ""
        if argv[0] == "getcap":
            return 0, f"{argv[-1]} cap_bpf,cap_perfmon=ep\n", ""
        if argv == ("rm", "-f", str(layout.backup)):
            return 1, "", "cleanup denied"
        return 0, "", ""

    runner = FakeRunner(handler)
    installer = RealtimeInstaller(tmp_path, layout=layout, runner=runner, elevated_prefix=())

    with pytest.raises(InstallError, match="backup cleanup"):
        installer.install()

    assert layout.receipt.read_bytes() == previous_receipt
    assert ("mv", str(layout.backup), str(layout.target)) in runner.calls


def test_nonprivileged_prefix_install_and_disable_use_real_filesystem(tmp_path: Path) -> None:
    layout = _layout(tmp_path)
    delegate = CommandRunner()

    class LocalCapabilityRunner:
        def executable_exists(self, executable: str) -> bool:
            return executable in {"getcap", "install", "mkdir", "mv", "rm", "setcap", "sha256sum"}

        def run(
            self,
            argv: tuple[str, ...],
            *,
            cwd: Path,
            timeout: float | None = None,
        ) -> CommandResult:
            if argv[0] == "setcap":
                return CommandResult(argv, 0, "", "")
            if argv[0] == "getcap":
                return CommandResult(argv, 0, f"{argv[-1]} cap_bpf,cap_perfmon=ep\n", "")
            return delegate.run(argv, cwd=cwd, timeout=timeout)

    installer = RealtimeInstaller(
        tmp_path,
        layout=layout,
        runner=LocalCapabilityRunner(),
        elevated_prefix=(),
    )

    installer.install()
    assert layout.target.read_bytes() == layout.source.read_bytes()
    assert layout.target.stat().st_mode & 0o777 == 0o755
    assert layout.receipt.is_file()
    installer.disable()
    assert not layout.target.exists()
    assert not layout.receipt.exists()
