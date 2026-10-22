import hashlib
import json
import os
import shutil
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
from test_persistence_verification import installed_boundary_without_privilege, owned_native

from aegisx_launcher import persistence_transaction as transaction
from aegisx_launcher import persistence_verification as verification
from aegisx_launcher.commands import CommandResult, CommandRunner
from aegisx_launcher.persistence_installer import PersistenceInstallError, RuntimeDependency
from aegisx_launcher.persistence_transaction import (
    PersistenceInstaller,
    PersistenceLayout,
    PersistenceRecoveryError,
)
from aegisx_launcher.persistence_verification import VerificationCompletionUnknown

PROOF = "a" * 64  # A transaction-test adapter result, NEVER a host acceptance claim.


class FixtureSystem(CommandRunner):
    """Only stand in for privileged tools/systemd; perform real fixture file I/O."""

    def __init__(self, layout: PersistenceLayout) -> None:
        self.layout = layout
        self.active = False
        self.enabled = False
        self.calls: list[tuple[str, ...]] = []
        self.failure: Callable[[tuple[str, ...]], bool] = lambda _argv: False

    def run(
        self,
        argv: tuple[str, ...],
        *,
        cwd: Path,
        timeout: float | None = None,
    ) -> CommandResult:
        self.calls.append(argv)
        if self.failure(argv):
            return CommandResult(argv, 1, "", "fixture tool failure")
        tool, args = Path(argv[0]).name, argv[1:]
        if tool == "systemctl":
            action = args[0]
            if action == "is-active":
                return CommandResult(
                    argv, 0 if self.active else 3, "active\n" if self.active else "inactive\n", ""
                )
            if action == "is-enabled":
                return CommandResult(
                    argv,
                    0 if self.enabled else 1,
                    "enabled\n" if self.enabled else "disabled\n",
                    "",
                )
            if action == "show":
                if "--property=DropInPaths" in args:
                    return CommandResult(argv, 0, "\n", "")
                role = "socket" if args[-1].endswith(".socket") else "service"
                path = self.layout.files[role][0]
                return CommandResult(argv, 0, f"{path}\n" if path.exists() else "\n", "")
            if action in {"stop", "disable"} and args[1] == "aegisx-persistence.socket":
                if not self.layout.files["socket"][0].exists():
                    return CommandResult(argv, 5, "", "unit not found")
            if action == "stop":
                self.active = False
            elif action == "start":
                self.active = True
            elif action == "enable":
                link = (
                    self.layout.files["socket"][0].parent
                    / "sockets.target.wants"
                    / "aegisx-persistence.socket"
                )
                link.parent.mkdir(mode=0o755, exist_ok=True)
                if not link.is_symlink():
                    link.symlink_to("../aegisx-persistence.socket")
                self.enabled = True
            elif action == "disable":
                link = (
                    self.layout.files["socket"][0].parent
                    / "sockets.target.wants"
                    / "aegisx-persistence.socket"
                )
                link.unlink(missing_ok=True)
                self.enabled = False
            elif action != "daemon-reload":
                raise AssertionError(f"unexpected systemd operation: {argv}")
        elif tool == "mkdir":
            path = Path(args[-1])
            assert path.is_relative_to(self.layout.prefix)
            path.mkdir(
                mode=int(next(arg.split("=", 1)[1] for arg in args if arg.startswith("--mode=")), 8)
            )
        elif tool == "install":
            source, target = map(Path, args[-2:])
            assert target.is_relative_to(self.layout.prefix)
            shutil.copyfile(source, target)
            target.chmod(
                int(next(arg.split("=", 1)[1] for arg in args if arg.startswith("--mode=")), 8)
            )
        elif tool == "mv":
            source, target = map(Path, args[-2:])
            assert source.is_relative_to(self.layout.prefix)
            assert target.is_relative_to(self.layout.prefix)
            if not target.exists():  # GNU mv --no-clobber silently skips an existing target.
                source.rename(target)
        elif tool in {"rm", "rmdir"}:
            path = Path(args[-1])
            assert path.is_relative_to(self.layout.prefix)
            if tool == "rm":
                path.unlink(missing_ok=True)
            else:
                path.rmdir()
        elif tool == "systemd-tmpfiles":
            self.layout.rate.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            if not self.layout.rate.exists():
                self.layout.rate.touch(mode=0o600)
        elif tool not in {"sync", "restorecon"}:
            raise AssertionError(f"unexpected privileged operation: {argv}")
        return CommandResult(argv, 0, "", "")


@pytest.fixture
def installation(tmp_path: Path) -> tuple[PersistenceInstaller, FixtureSystem]:
    source = tmp_path / "collector"
    shutil.copyfile("/usr/bin/true", source)
    source.chmod(0o755)
    verifier = source.with_name("aegisx-persistence-verify")
    shutil.copyfile("/usr/bin/true", verifier)
    verifier.chmod(0o755)
    prefix = tmp_path / "system"
    prefix.mkdir(mode=0o700)
    layout = PersistenceLayout(source, tmp_path / "state/persistence-consent.json", prefix)
    system = FixtureSystem(layout)
    return PersistenceInstaller(layout, runner=system, elevated_prefix=()), system


def test_install_commits_only_after_proof_and_preserves_runtime_record(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.layout.rate.parent.mkdir(mode=0o755, parents=True)
    installer.layout.rate.write_bytes(b"r" * 64)
    installer.layout.rate.chmod(0o600)

    def prove() -> str:
        assert system.active and not system.enabled
        assert not installer.layout.receipt.exists()
        assert all(path.is_file() for path, _mode in installer.layout.files.values())
        return PROOF

    result = installer.install(confirmed=True, verify=prove)
    assert result.changed and not result.recovery_required
    assert system.active and system.enabled
    receipt = json.loads(installer.layout.receipt.read_text())
    assert receipt["sandbox_report_sha256"] == PROOF
    assert receipt["authorized_uid"] == os.getuid()
    assert installer.layout.rate.read_bytes() == b"r" * 64
    assert installer.layout.receipt.stat().st_mode & 0o777 == 0o600
    assert not installer.layout.lock.exists()
    for role, (path, mode) in installer.layout.files.items():
        assert path.stat().st_mode & 0o777 == mode
        assert receipt["files"][role] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_new_install_owns_verifier_and_versioned_profile_receipt(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    receipt = json.loads(installer.layout.receipt.read_text())
    assert receipt["version"] == 2
    assert receipt["verification_profile_version"] == 2
    assert set(receipt["files"]) == {
        "helper",
        "verifier",
        "policy",
        "socket",
        "service",
        "tmpfiles",
    }
    verifier, mode = installer.layout.files["verifier"]
    assert (
        verifier.read_bytes()
        == installer.layout.source.with_name("aegisx-persistence-verify").read_bytes()
    )
    assert stat.S_IMODE(verifier.stat().st_mode) == mode == 0o755
    assert system.enabled


def test_missing_verifier_source_cannot_stage_or_start_an_installation(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.layout.source.with_name("aegisx-persistence-verify").unlink()
    with pytest.raises(PersistenceInstallError):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert not system.calls
    assert not installer.layout.receipt.exists()


def legacy_receipt(installer: PersistenceInstaller) -> bytes:
    """Produce a coherent five-artifact installation, without new-profile consent."""
    receipt = json.loads(installer.layout.receipt.read_text())
    receipt["version"] = 1
    del receipt["verification_profile_version"]
    del receipt["files"]["verifier"]
    installer.layout.files["verifier"][0].unlink()
    raw = json.dumps(receipt).encode()
    installer.layout.receipt.write_bytes(raw)
    return raw


@pytest.mark.parametrize("operation", ["upgrade", "disable", "reject"])
def test_coherent_v1_is_not_new_consent_and_can_upgrade_disable_or_rollback(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    operation: str,
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    old = legacy_receipt(installer)
    before = {r: p.read_bytes() for r, (p, _) in installer.layout.files.items() if p.exists()}
    calls = len(system.calls)
    with pytest.raises(PersistenceInstallError, match="consent"):
        installer.install(verify=lambda: PROOF)
    assert len(system.calls) == calls and installer.layout.receipt.read_bytes() == old
    if operation == "disable":
        installer.disable(confirmed=True)
        assert not installer.layout.receipt.exists()
        assert not any(p.exists() for p, _ in installer.layout.files.values())
    elif operation == "upgrade":
        installer.install(confirmed=True, verify=lambda: PROOF)
        receipt = json.loads(installer.layout.receipt.read_text())
        assert receipt["version"] == receipt["verification_profile_version"] == 2
        assert installer.layout.files["verifier"][0].is_file()
    else:

        def reject() -> str:
            raise PersistenceInstallError("fixture gate rejected")

        with pytest.raises(PersistenceInstallError, match="gate rejected"):
            installer.install(confirmed=True, verify=reject)
        assert installer.layout.receipt.read_bytes() == old
        assert {
            r: p.read_bytes() for r, (p, _) in installer.layout.files.items() if p.exists()
        } == before
        assert not installer.layout.lock.exists()


def test_v1_cannot_silently_adopt_an_unreceipted_verifier(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, _ = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    old = legacy_receipt(installer)
    verifier, _ = installer.layout.files["verifier"]
    shutil.copyfile(installer.layout.verifier_source, verifier)
    verifier.chmod(0o755)
    with pytest.raises(PersistenceRecoveryError, match="incomplete"):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert installer.layout.receipt.read_bytes() == old
    assert verifier.exists()


def test_changed_verifier_after_acceptance_never_enables_boot_activation(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation

    def tamper() -> str:
        with installer.layout.files["verifier"][0].open("ab") as stream:
            stream.write(b"changed during fixture acceptance")
        return PROOF

    with pytest.raises(PersistenceInstallError, match="changed after verification"):
        installer.install(confirmed=True, verify=tamper)
    assert not any(
        Path(call[0]).name == "systemctl" and call[1] == "enable" for call in system.calls
    )
    assert not installer.layout.receipt.exists()


@pytest.mark.parametrize(
    "mutation", ["missing_profile", "old_profile", "bool_profile", "extra", "missing_role"]
)
def test_invalid_v2_receipt_never_authorizes_disable(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    mutation: str,
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    receipt = json.loads(installer.layout.receipt.read_text())
    if mutation == "missing_profile":
        del receipt["verification_profile_version"]
    elif mutation == "old_profile":
        receipt["verification_profile_version"] = 1
    elif mutation == "bool_profile":
        receipt["verification_profile_version"] = True
    elif mutation == "extra":
        receipt["files"]["extra"] = PROOF
    else:
        del receipt["files"]["verifier"]
    raw = json.dumps(receipt).encode()
    installer.layout.receipt.write_bytes(raw)
    calls = len(system.calls)
    with pytest.raises(PersistenceInstallError, match="invalid consent"):
        installer.disable(confirmed=True)
    assert len(system.calls) == calls
    assert installer.layout.receipt.read_bytes() == raw
    assert all(path.exists() for path, _ in installer.layout.files.values())


def test_changed_loader_resolution_after_proof_cannot_enable(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installer, system = installation
    original = transaction.inspect_runtime
    changed = False

    def resolve(artifact: object) -> tuple[RuntimeDependency, ...]:
        dependencies = original(artifact)
        if changed:
            return (
                *dependencies,
                RuntimeDependency(Path("/uninspected/loader-choice.so"), "b" * 64),
            )
        return dependencies

    monkeypatch.setattr(transaction, "inspect_runtime", resolve)

    def change_resolution() -> str:
        nonlocal changed
        changed = True
        return PROOF

    with pytest.raises(PersistenceInstallError, match="runtime"):
        installer.install(confirmed=True, verify=change_resolution)
    assert not system.enabled and not system.active
    assert not installer.layout.receipt.exists()
    assert not any(Path(c[0]).name == "systemctl" and c[1] == "enable" for c in system.calls)


def test_runtime_rejection_cannot_restart_previous_deployment_with_changed_loader(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    previous = installer.layout.receipt.read_bytes()
    before = {role: path.read_bytes() for role, (path, _) in installer.layout.files.items()}
    original = transaction.inspect_runtime
    changed = False

    def resolve(artifact: object) -> tuple[RuntimeDependency, ...]:
        if changed:
            raise PersistenceInstallError("runtime preload policy changed")
        return original(artifact)

    monkeypatch.setattr(transaction, "inspect_runtime", resolve)

    def reject_with_changed_runtime() -> str:
        nonlocal changed
        changed = True
        raise PersistenceInstallError("runtime policy changed during fixture verification")

    with pytest.raises(PersistenceRecoveryError, match="recovery"):
        installer.install(confirmed=True, verify=reject_with_changed_runtime)
    assert installer.layout.receipt.read_bytes() == previous
    assert {role: path.read_bytes() for role, (path, _) in installer.layout.files.items()} == before
    assert installer.layout.lock.exists()
    assert not system.active and not system.enabled


def test_upgrade_proof_failure_restores_previous_files_receipt_and_socket_state(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    old_files = {role: path.read_bytes() for role, (path, _mode) in installer.layout.files.items()}
    old_receipt = installer.layout.receipt.read_bytes()
    with installer.layout.source.open("ab") as source:
        source.write(b"new release")

    def reject() -> str:
        raise PersistenceInstallError("fixture proof failure")

    with pytest.raises(PersistenceInstallError, match="proof failure"):
        installer.install(confirmed=True, verify=reject)
    assert {
        role: path.read_bytes() for role, (path, _mode) in installer.layout.files.items()
    } == old_files
    assert installer.layout.receipt.read_bytes() == old_receipt
    assert system.active and system.enabled
    assert not installer.layout.lock.exists()


def test_unknown_native_completion_preserves_upgrade_lock_backup_and_old_receipt(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, _system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    previous_receipt = installer.layout.receipt.read_bytes()
    helper = installer.layout.files["helper"][0]
    old_helper = helper.read_bytes()
    verifier = installer.layout.files["verifier"][0]
    old_verifier = verifier.read_bytes()
    installer.layout.rate.write_bytes(b"r" * 64)
    with installer.layout.source.open("ab") as stream:
        stream.write(b"upgrade fixture")
    with installer.layout.verifier_source.open("ab") as stream:
        stream.write(b"verifier upgrade fixture")
    wrapper = subprocess.Popen(("/usr/bin/true",))  # An exited wrapper is NOT native proof.
    wrapper.wait(timeout=2)

    def unknown() -> str:
        raise VerificationCompletionUnknown(wrapper)

    with pytest.raises(VerificationCompletionUnknown) as error:
        installer.install(confirmed=True, verify=unknown)
    assert error.value.process is wrapper
    assert installer.layout.lock.is_dir()
    assert installer.layout.receipt.read_bytes() == previous_receipt
    assert helper.read_bytes() == installer.layout.source.read_bytes()
    assert helper.with_name(helper.name + ".previous").read_bytes() == old_helper
    assert verifier.read_bytes() == installer.layout.verifier_source.read_bytes()
    assert verifier.with_name(verifier.name + ".previous").read_bytes() == old_verifier
    assert installer.layout.rate.read_bytes() == b"r" * 64


def test_public_verifier_final_interrupt_cannot_trigger_transaction_rollback(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installer, _system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    receipt = installer.layout.receipt.read_bytes()
    helper = installer.layout.files["helper"][0]
    before = helper.read_bytes()
    with installer.layout.source.open("ab") as stream:
        stream.write(b"new fixture release")
    installed_boundary_without_privilege(monkeypatch)
    process, _expected = owned_native("early")
    monkeypatch.setattr(verification, "_OwnedNative", lambda: process)

    def unknown(*args: object) -> None:
        raise VerificationCompletionUnknown(process)

    monkeypatch.setattr(verification, "_coordinate", unknown)
    calls = 0

    def mask(*args: object) -> set[int]:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise KeyboardInterrupt
        return set()

    monkeypatch.setattr(verification.signal, "pthread_sigmask", mask)

    def verify() -> str:
        verification.InstalledVerifier().acquire(confirmed=True)
        raise AssertionError("unexpected completed acquisition")

    try:
        with pytest.raises(VerificationCompletionUnknown):
            installer.install(confirmed=True, verify=verify)
        assert installer.layout.lock.is_dir()
        assert installer.layout.receipt.read_bytes() == receipt
        assert helper.read_bytes() == installer.layout.source.read_bytes()
        assert helper.with_name(helper.name + ".previous").read_bytes() == before
    finally:
        process.wait(timeout=2)


def test_completed_public_native_refusal_rolls_upgrade_back_without_recovery_lock(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installer, _system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    receipt = installer.layout.receipt.read_bytes()
    helper = installer.layout.files["helper"][0]
    before = helper.read_bytes()
    with installer.layout.source.open("ab") as stream:
        stream.write(b"rejected upgrade fixture")
    installed_boundary_without_privilege(monkeypatch)
    process, _expected = owned_native("early")
    monkeypatch.setattr(verification, "_OwnedNative", lambda: process)

    def verify() -> str:
        verification.InstalledVerifier().acquire(confirmed=True)
        raise AssertionError("unexpected acquisition")

    try:
        with pytest.raises(verification.VerificationRejected, match="initialization refused"):
            installer.install(confirmed=True, verify=verify)
        assert installer.layout.receipt.read_bytes() == receipt
        assert helper.read_bytes() == before
        assert not installer.layout.lock.exists()
        assert not helper.with_name(helper.name + ".previous").exists()
    finally:
        process.wait(timeout=2)


def test_disable_preserves_journal_realtime_and_rate(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    journal = installer.layout.receipt.parent / "outbox.sqlite3"
    journal.write_bytes(b"authoritative evidence fixture")
    realtime = installer.layout.receipt.parent / "realtime-consent.json"
    realtime.write_bytes(b"existing realtime consent")
    ebpf = installer.layout.files["helper"][0].with_name("aegisx-ebpf-helper")
    ebpf.write_bytes(b"existing independent process helper")
    rate = installer.layout.rate.read_bytes()
    result = installer.disable(confirmed=True)
    assert result.changed and not result.recovery_required
    assert not system.active and not system.enabled
    assert not installer.layout.receipt.exists()
    assert all(not path.exists() for path, _mode in installer.layout.files.values())
    assert journal.read_bytes() == b"authoritative evidence fixture"
    assert realtime.read_bytes() == b"existing realtime consent"
    assert ebpf.read_bytes() == b"existing independent process helper"
    assert installer.layout.rate.read_bytes() == rate


@pytest.mark.parametrize("operation", ["install", "disable"])
def test_missing_consent_has_zero_filesystem_or_command_side_effects(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    operation: str,
) -> None:
    installer, system = installation
    before = list(installer.layout.prefix.rglob("*"))
    with pytest.raises(PersistenceInstallError, match=r"consent|confirmation"):
        if operation == "install":
            installer.install(verify=lambda: PROOF)
        else:
            installer.disable()
    assert not system.calls
    assert list(installer.layout.prefix.rglob("*")) == before
    assert not installer.layout.receipt.parent.exists()


def test_missing_verifier_is_refused_before_host_mutation(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    with pytest.raises(PersistenceInstallError, match="verification adapter"):
        installer.install(confirmed=True)
    assert not system.calls
    assert not installer.layout.receipt.parent.exists()


@pytest.mark.parametrize(
    "failure_point", ["stage", "rename", "reload", "tmpfiles", "start", "enable"]
)
def test_first_install_tool_failure_leaves_no_enabled_service_or_receipt(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    failure_point: str,
) -> None:
    installer, system = installation
    failed = False

    def fail_once(argv: tuple[str, ...]) -> bool:
        nonlocal failed
        tool = Path(argv[0]).name
        hit = (
            (failure_point == "stage" and tool == "install")
            or (failure_point == "rename" and tool == "mv")
            or (failure_point == "reload" and tool == "systemctl" and argv[1] == "daemon-reload")
            or (failure_point == "tmpfiles" and tool == "systemd-tmpfiles")
            or (
                failure_point in {"start", "enable"}
                and tool == "systemctl"
                and argv[1] == failure_point
            )
        )
        if hit and not failed:
            failed = True
            return True
        return False

    system.failure = fail_once
    with pytest.raises(PersistenceInstallError):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert failed
    assert not system.active and not system.enabled
    assert not installer.layout.receipt.exists()
    assert all(not path.exists() for path, _mode in installer.layout.files.values())
    assert not installer.layout.lock.exists()


@pytest.mark.parametrize("value", [None, False, True, "", "report", "F" * 64])
def test_ambiguous_or_invalid_proof_cannot_commit(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    value: object,
) -> None:
    installer, system = installation
    with pytest.raises(PersistenceInstallError, match="proof"):
        installer.install(confirmed=True, verify=lambda: value)  # type: ignore[arg-type,return-value]
    assert not installer.layout.receipt.exists()
    assert not system.active and not system.enabled


@pytest.mark.parametrize("signal", [KeyboardInterrupt, SystemExit])
def test_interrupt_before_commit_rolls_back(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    signal: type[BaseException],
) -> None:
    installer, system = installation

    def interrupt() -> str:
        raise signal

    with pytest.raises(signal):
        installer.install(confirmed=True, verify=interrupt)
    assert not system.active and not system.enabled
    assert not installer.layout.receipt.exists()
    assert not installer.layout.lock.exists()


def test_interrupt_after_commit_does_not_attempt_impossible_rollback(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    with installer.layout.source.open("ab") as stream:
        stream.write(b"new version")

    def interrupt_cleanup(argv: tuple[str, ...]) -> bool:
        if Path(argv[0]).name == "rm" and argv[-1].endswith(".previous"):
            raise KeyboardInterrupt
        return False

    system.failure = interrupt_cleanup
    with pytest.raises(PersistenceRecoveryError, match="committed"):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert system.active and system.enabled
    assert installer.layout.lock.exists()
    receipt = json.loads(installer.layout.receipt.read_text())
    helper = installer.layout.files["helper"][0]
    assert receipt["files"]["helper"] == hashlib.sha256(helper.read_bytes()).hexdigest()


def test_second_interrupt_during_rollback_keeps_recovery_lock(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    with installer.layout.source.open("ab") as stream:
        stream.write(b"new version")
    calls = 0

    def interrupt_rollback(argv: tuple[str, ...]) -> bool:
        nonlocal calls
        if Path(argv[0]).name == "systemctl" and argv[1] == "stop":
            calls += 1
            if calls == 2:
                raise KeyboardInterrupt
        return False

    system.failure = interrupt_rollback

    def reject() -> str:
        raise PersistenceInstallError("rejected")

    with pytest.raises(PersistenceRecoveryError):
        installer.install(confirmed=True, verify=reject)
    assert installer.layout.lock.exists()


def test_disable_is_idempotent_when_nothing_is_installed(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    assert not installer.disable(confirmed=True).changed
    assert not system.calls
    assert not installer.layout.receipt.parent.exists()


def test_provisioning_success_without_rate_file_cannot_commit(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installer, system = installation
    original = system.run

    def missing_rate(
        argv: tuple[str, ...],
        *,
        cwd: Path,
        timeout: float | None = None,
    ) -> CommandResult:
        if Path(argv[0]).name == "systemd-tmpfiles":
            return CommandResult(argv, 0, "", "")
        return original(argv, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(system, "run", missing_rate)
    with pytest.raises(PersistenceInstallError, match="admission"):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert not system.active and not system.enabled
    assert not installer.layout.receipt.exists()


def test_partial_staging_file_is_cleaned_without_stopping_old_collector(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    old_receipt = installer.layout.receipt.read_bytes()
    old_helper = installer.layout.files["helper"][0].read_bytes()
    with installer.layout.source.open("ab") as stream:
        stream.write(b"new version")
    original = system.run
    failed = False

    def partial_copy(
        argv: tuple[str, ...],
        *,
        cwd: Path,
        timeout: float | None = None,
    ) -> CommandResult:
        nonlocal failed
        result = original(argv, cwd=cwd, timeout=timeout)
        if Path(argv[0]).name == "install" and not failed:
            failed = True
            target = Path(argv[-1])
            target.write_bytes(b"partial")
            target.chmod(0o600)
            return CommandResult(argv, 1, "", "partial copy")
        return result

    monkeypatch.setattr(system, "run", partial_copy)
    with pytest.raises(PersistenceInstallError):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert installer.layout.receipt.read_bytes() == old_receipt
    assert installer.layout.files["helper"][0].read_bytes() == old_helper
    assert system.active and system.enabled
    assert not installer.layout.lock.exists()


@pytest.mark.parametrize("name", ["helper", "verifier", "policy", "socket", "service", "tmpfiles"])
def test_interrupted_backup_rename_after_effect_is_rolled_back(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    previous = {role: path.read_bytes() for role, (path, _mode) in installer.layout.files.items()}
    receipt = installer.layout.receipt.read_bytes()
    original = system.run
    failed = False

    def ambiguous_move(
        argv: tuple[str, ...],
        *,
        cwd: Path,
        timeout: float | None = None,
    ) -> CommandResult:
        nonlocal failed
        result = original(argv, cwd=cwd, timeout=timeout)
        if (
            Path(argv[0]).name == "mv"
            and argv[-2] == str(installer.layout.files[name][0])
            and not failed
        ):
            failed = True
            return CommandResult(argv, 1, "", "rename completed but tool reported failure")
        return result

    monkeypatch.setattr(system, "run", ambiguous_move)
    with pytest.raises(PersistenceInstallError):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert failed
    assert {
        role: path.read_bytes() for role, (path, _mode) in installer.layout.files.items()
    } == previous
    assert installer.layout.receipt.read_bytes() == receipt
    assert system.active and system.enabled
    assert not installer.layout.lock.exists()


def test_cleanup_failure_after_commit_preserves_new_release_and_recovery_lock(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    with installer.layout.source.open("ab") as stream:
        stream.write(b"new version")
    system.failure = lambda argv: Path(argv[0]).name == "rm" and argv[-1].endswith(".previous")
    result = installer.install(confirmed=True, verify=lambda: PROOF)
    assert result.changed and result.recovery_required
    assert installer.layout.lock.exists()
    assert system.active and system.enabled
    helper = installer.layout.files["helper"][0]
    assert helper.read_bytes() == installer.layout.source.read_bytes()
    with pytest.raises(PersistenceRecoveryError, match="recovery"):
        installer.disable(confirmed=True)


def test_rollback_restore_failure_keeps_backups_and_collector_stopped(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    old_helper = installer.layout.files["helper"][0].read_bytes()

    def reject_with_broken_restore() -> str:
        system.failure = lambda argv: Path(argv[0]).name == "mv" and argv[-2].endswith(".previous")
        raise PersistenceInstallError("proof rejected")

    with pytest.raises(PersistenceRecoveryError):
        installer.install(confirmed=True, verify=reject_with_broken_restore)
    helper = installer.layout.files["helper"][0]
    assert helper.with_name(helper.name + ".previous").read_bytes() == old_helper
    assert installer.layout.lock.exists()
    assert not system.active and not system.enabled


@pytest.mark.parametrize("operation", ["install", "disable"])
def test_editable_python_lifecycle_must_never_run_as_root(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    installer, system = installation
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(PersistenceInstallError, match="unprivileged"):
        if operation == "install":
            installer.install(confirmed=True, verify=lambda: PROOF)
        else:
            installer.disable(confirmed=True)
    assert not system.calls


def test_foreign_boot_link_is_refused_before_privileged_commands(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    link = (
        installer.layout.prefix
        / "etc/systemd/system/sockets.target.wants/aegisx-persistence.socket"
    )
    link.parent.mkdir(mode=0o755, parents=True)
    link.symlink_to("/foreign/socket")
    with pytest.raises(PersistenceInstallError, match="boot link"):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert not system.calls
    assert link.readlink() == Path("/foreign/socket")


def test_forged_receipt_cannot_adopt_policy_for_another_uid(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    policy = installer.layout.files["policy"][0]
    policy.write_text(json.dumps({"version": 1, "authorized_uid": os.getuid() + 1}))
    receipt = json.loads(installer.layout.receipt.read_text())
    receipt["files"]["policy"] = hashlib.sha256(policy.read_bytes()).hexdigest()
    installer.layout.receipt.write_text(json.dumps(receipt))
    system.calls.clear()
    with pytest.raises(PersistenceInstallError, match="policy"):
        installer.disable(confirmed=True)
    assert not system.calls
    assert system.active and system.enabled


def test_duplicate_receipt_keys_are_rejected(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    raw = installer.layout.receipt.read_bytes()
    installer.layout.receipt.write_bytes(b'{"version":0,' + raw[1:])
    system.calls.clear()
    with pytest.raises(PersistenceInstallError, match="receipt"):
        installer.disable(confirmed=True)
    assert not system.calls


def test_receipt_parent_symlink_is_rejected_without_following(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    parent = installer.layout.receipt.parent
    moved = parent.with_name("original-state")
    parent.rename(moved)
    parent.symlink_to(moved, target_is_directory=True)
    system.calls.clear()
    with pytest.raises(PersistenceInstallError, match="ancestor"):
        installer.disable(confirmed=True)
    assert not system.calls
    assert (moved / installer.layout.receipt.name).exists()


def test_receipt_write_rechecks_private_parent(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, _system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    raw = installer.layout.receipt.read_bytes()
    installer.layout.receipt.parent.chmod(0o755)
    with pytest.raises(PersistenceInstallError, match="private"):
        installer._write_receipt(None)
    assert installer.layout.receipt.read_bytes() == raw


def test_receipt_directory_sync_failure_restores_old_receipt_and_release(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    receipt = installer.layout.receipt.read_bytes()
    old_files = {role: path.read_bytes() for role, (path, _) in installer.layout.files.items()}
    original = os.fsync
    failed = False

    def fail_directory_once(fd: int) -> None:
        nonlocal failed
        if stat.S_ISDIR(os.fstat(fd).st_mode) and not failed:
            failed = True
            raise OSError("fixture directory sync failure")
        original(fd)

    monkeypatch.setattr(os, "fsync", fail_directory_once)
    with pytest.raises(OSError, match="directory sync"):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert failed
    assert installer.layout.receipt.read_bytes() == receipt
    assert {
        role: path.read_bytes() for role, (path, _) in installer.layout.files.items()
    } == old_files
    assert system.active and system.enabled
    assert not installer.layout.lock.exists()


def test_stop_failure_during_rollback_does_not_replace_live_files(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    old_receipt = installer.layout.receipt.read_bytes()
    with installer.layout.source.open("ab") as stream:
        stream.write(b"new release")

    def reject() -> str:
        system.failure = lambda argv: Path(argv[0]).name == "systemctl" and argv[1] == "stop"
        raise PersistenceInstallError("fixture verification failure")

    with pytest.raises(PersistenceRecoveryError):
        installer.install(confirmed=True, verify=reject)
    helper = installer.layout.files["helper"][0]
    assert helper.read_bytes() == installer.layout.source.read_bytes()
    assert helper.with_name(helper.name + ".previous").exists()
    assert installer.layout.receipt.read_bytes() == old_receipt
    assert installer.layout.lock.exists()


def test_changed_payload_after_verification_cannot_commit(
    installation: tuple[PersistenceInstaller, FixtureSystem],
) -> None:
    installer, system = installation

    def change_installed_file() -> str:
        installer.layout.files["policy"][0].write_bytes(b"changed after initial hash")
        return PROOF

    with pytest.raises(PersistenceInstallError, match="changed"):
        installer.install(confirmed=True, verify=change_installed_file)
    assert not system.active and not system.enabled
    assert not installer.layout.receipt.exists()
    assert not installer.layout.lock.exists()


def test_enable_success_without_enabled_state_cannot_commit(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installer, system = installation
    original = system.run

    def no_enable(
        argv: tuple[str, ...], *, cwd: Path, timeout: float | None = None
    ) -> CommandResult:
        if Path(argv[0]).name == "systemctl" and argv[1] == "enable":
            return CommandResult(argv, 0, "", "")
        return original(argv, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(system, "run", no_enable)
    with pytest.raises(PersistenceInstallError, match="enabled"):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert not system.active and not system.enabled
    assert not installer.layout.receipt.exists()


@pytest.mark.parametrize("suffix", [".previous", ".installing"])
def test_stale_transaction_files_require_recovery_without_commands(
    installation: tuple[PersistenceInstaller, FixtureSystem], suffix: str
) -> None:
    installer, system = installation
    helper = installer.layout.files["helper"][0]
    helper.parent.mkdir(mode=0o755, parents=True)
    stale = helper.with_name(helper.name + suffix)
    stale.write_bytes(b"preserve for manual recovery")
    with pytest.raises(PersistenceRecoveryError):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert not system.calls
    assert stale.read_bytes() == b"preserve for manual recovery"


@pytest.mark.parametrize("outcome", ["timeout", "interrupt"])
def test_uncertain_privileged_command_does_not_race_with_rollback(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
    outcome: str,
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    raw = installer.layout.receipt.read_bytes()
    original = system.run
    failed = False

    def uncertain_move(
        argv: tuple[str, ...], *, cwd: Path, timeout: float | None = None
    ) -> CommandResult:
        nonlocal failed
        result = original(argv, cwd=cwd, timeout=timeout)
        if Path(argv[0]).name == "mv" and not failed:
            failed = True
            if outcome == "interrupt":
                raise KeyboardInterrupt
            return CommandResult(argv, 124, "", "child completion is unknown")
        return result

    monkeypatch.setattr(system, "run", uncertain_move)
    with pytest.raises(PersistenceRecoveryError, match="uncertain"):
        installer.install(confirmed=True, verify=lambda: PROOF)
    assert failed
    helper = installer.layout.files["helper"][0]
    assert helper.with_name(helper.name + ".previous").exists()
    assert not helper.exists()  # No competing restore while the root command may still run.
    assert installer.layout.receipt.read_bytes() == raw
    assert installer.layout.lock.exists()


@pytest.mark.parametrize("tool", ["rm", "mv"])
def test_uncertain_restore_command_stops_all_further_privileged_operations(
    installation: tuple[PersistenceInstaller, FixtureSystem],
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    original = system.run
    cutoff = 0

    def reject() -> str:
        def timeout_restore(
            argv: tuple[str, ...], *, cwd: Path, timeout: float | None = None
        ) -> CommandResult:
            nonlocal cutoff
            result = original(argv, cwd=cwd, timeout=timeout)
            if Path(argv[0]).name == tool and not cutoff:
                cutoff = len(system.calls)
                return CommandResult(argv, 124, "", "fixture uncertain restore")
            return result

        monkeypatch.setattr(system, "run", timeout_restore)
        raise PersistenceInstallError("fixture reject")

    with pytest.raises(PersistenceRecoveryError):
        installer.install(confirmed=True, verify=reject)
    assert cutoff
    assert len(system.calls) == cutoff
    assert installer.layout.lock.exists()


@pytest.mark.parametrize("enabled,active", [(False, False), (False, True), (True, False)])
def test_rollback_restores_nondefault_socket_lifecycle_state(
    installation: tuple[PersistenceInstaller, FixtureSystem], enabled: bool, active: bool
) -> None:
    installer, system = installation
    installer.install(confirmed=True, verify=lambda: PROOF)
    if not enabled:
        system.run(("/usr/bin/systemctl", "disable", "aegisx-persistence.socket"), cwd=Path("/"))
    system.active = active
    raw = installer.layout.receipt.read_bytes()

    def reject() -> str:
        raise PersistenceInstallError("fixture reject")

    with pytest.raises(PersistenceInstallError, match="fixture reject"):
        installer.install(confirmed=True, verify=reject)
    assert (system.enabled, system.active) == (enabled, active)
    assert installer.layout.receipt.read_bytes() == raw
    assert not installer.layout.lock.exists()
