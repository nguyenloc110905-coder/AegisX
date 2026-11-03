"""Real disposable-file transactions; only capabilities/native capture are doubled."""

import json
import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from test_installer import _layout

from aegisx_launcher.commands import CommandResult, CommandRunner
from aegisx_launcher.installer import InstallError, RealtimeInstaller


@pytest.fixture
def transaction(tmp_path, monkeypatch):
    base = _layout(tmp_path)
    assert "provenance_receipt" in base.__dataclass_fields__, "root receipt layout missing"
    layout = replace(
        base, provenance_receipt=tmp_path / "root-consent" / "exec-provenance-consent.json"
    )
    layout.provenance_proof.write_text("raise SystemExit(0)\n")
    layout.credential_proof.write_text("raise SystemExit(0)\n")
    layout.target.parent.mkdir()
    layout.target.write_bytes(b"old helper")
    layout.receipt.parent.mkdir()
    layout.receipt.write_bytes(b"old lifecycle receipt")
    layout.credential_receipt.write_bytes(b"old credential receipt")
    layout.provenance_receipt.parent.mkdir()
    layout.provenance_receipt.write_bytes(b"old provenance receipt")
    delegate = CommandRunner()
    calls = []
    fault = {"phase": None, "fired": False}

    class Runner:
        def executable_exists(self, name):
            return True

        def run(self, argv, *, cwd, timeout=None):
            calls.append(argv)
            phase = fault["phase"]
            fail = (
                (phase == "proof" and str(layout.provenance_proof) in argv)
                or (
                    phase == "stage"
                    and argv[0] == "install"
                    and argv[-1].endswith(".consent-staging")
                )
                or (
                    phase == "rename"
                    and argv[0] == "mv"
                    and argv[-1] == str(layout.provenance_receipt)
                )
                or (
                    phase == "sync"
                    and argv[0] == "sync"
                    and argv[-1] == str(layout.provenance_receipt.parent)
                )
                or (phase == "cleanup" and argv == ("rm", "-f", str(layout.backup)))
            )
            if fail and not fault["fired"]:
                fault["fired"] = True
                return CommandResult(argv, 1, "", "injected transaction failure")
            if argv[0] == "setcap":
                return CommandResult(argv, 0, "", "")
            if argv[0] == "getcap":
                return CommandResult(argv, 0, f"{argv[-1]} cap_bpf,cap_perfmon=ep\n", "")
            return delegate.run(argv, cwd=cwd, timeout=timeout)

    installer = RealtimeInstaller(tmp_path, layout=layout, runner=Runner(), elevated_prefix=())
    # This is a nonprivileged custom-prefix transaction. Native metadata proof
    # is stubbed, but install/hash/rename/sync/rollback operate on real files.
    return installer, layout, calls, fault


@pytest.mark.parametrize(
    "credential,provenance", [(False, False), (True, False), (False, True), (True, True)]
)
def test_install_only_renews_explicitly_consented_feature(transaction, credential, provenance):
    installer, layout, calls, _ = transaction
    installer.install(credential_consent=credential, provenance_consent=provenance)
    assert layout.target.read_bytes() == b"trusted helper"
    assert json.loads(layout.receipt.read_bytes())["version"] == 1
    if provenance:
        receipt = json.loads(layout.provenance_receipt.read_bytes())
        assert receipt["feature"] == "exec_file_provenance"
        assert receipt["helper_path"] == str(layout.target)
        assert layout.provenance_receipt.stat().st_mode & 0o777 == 0o644
        assert (
            sys.executable,
            "-I",
            "-B",
            str(layout.provenance_proof),
            str(layout.staging),
        ) in calls
    else:
        assert layout.provenance_receipt.read_bytes() == b"old provenance receipt"
    if credential:
        assert json.loads(layout.credential_receipt.read_bytes())["feature"] == "credential_changes"
    elif provenance:
        assert layout.credential_receipt.read_bytes() == b"old credential receipt"
    else:
        assert not layout.credential_receipt.exists()  # Preserve legacy reinstall behavior.


@pytest.mark.parametrize("phase", ["proof", "stage", "rename", "sync", "cleanup"])
def test_failure_restores_helper_and_all_receipts_exactly(transaction, phase):
    installer, layout, _, fault = transaction
    fault["phase"] = phase
    with pytest.raises(InstallError):
        installer.install(provenance_consent=True)
    assert fault["fired"]
    assert layout.target.read_bytes() == b"old helper"
    assert layout.receipt.read_bytes() == b"old lifecycle receipt"
    assert layout.credential_receipt.read_bytes() == b"old credential receipt"
    assert layout.provenance_receipt.read_bytes() == b"old provenance receipt"
    assert not layout.backup.exists()


def test_disable_removes_only_provenance_receipt(transaction):
    installer, layout, _, _ = transaction
    installer.disable_provenance()
    assert not layout.provenance_receipt.exists()
    assert layout.target.read_bytes() == b"old helper"
    assert layout.receipt.read_bytes() == b"old lifecycle receipt"
    assert layout.credential_receipt.read_bytes() == b"old credential receipt"


def test_writable_provenance_parent_fails_before_install(transaction):
    installer, layout, calls, _ = transaction
    layout.provenance_receipt.parent.chmod(0o777)
    with pytest.raises(InstallError):
        installer.install(provenance_consent=True)
    assert calls == []
    assert layout.target.read_bytes() == b"old helper"


def test_symlink_receipt_is_not_overwritten(transaction, tmp_path):
    installer, layout, _, _ = transaction
    original = tmp_path / "unrelated"
    original.write_bytes(b"not consent")
    layout.provenance_receipt.unlink()
    layout.provenance_receipt.symlink_to(original)
    with pytest.raises(InstallError):
        installer.install(provenance_consent=True)
    assert original.read_bytes() == b"not consent"


@pytest.mark.parametrize(
    "phase", ["file_sync", "hash", "helper_swap", "lifecycle_receipt", "credential_receipt"]
)
def test_additional_commit_boundaries_restore_all_old_evidence(transaction, monkeypatch, phase):
    installer, layout, _, _ = transaction
    original_run = installer._runner.run
    original_replace = os.replace
    fired = False

    def run(argv, *, cwd, timeout=None):
        nonlocal fired
        fail = (
            (phase == "file_sync" and argv[0] == "sync" and argv[-1].endswith(".consent-staging"))
            or (
                phase == "hash" and argv[0] == "sha256sum" and argv[-1].endswith(".consent-staging")
            )
            or (phase == "helper_swap" and argv == ("mv", str(layout.staging), str(layout.target)))
        )
        if fail and not fired:
            fired = True
            return CommandResult(argv, 1, "", "injected boundary failure")
        return original_run(argv, cwd=cwd, timeout=timeout)

    def replace_file(source, destination):
        nonlocal fired
        fail = (phase == "lifecycle_receipt" and Path(destination) == layout.receipt) or (
            phase == "credential_receipt" and Path(destination) == layout.credential_receipt
        )
        if fail and not fired:
            fired = True
            raise OSError("injected receipt rename failure")
        return original_replace(source, destination)

    monkeypatch.setattr(installer._runner, "run", run)
    monkeypatch.setattr("aegisx_launcher.installer.os.replace", replace_file)
    with pytest.raises(InstallError):
        installer.install(provenance_consent=True, credential_consent=True)
    assert fired
    assert layout.target.read_bytes() == b"old helper"
    assert layout.receipt.read_bytes() == b"old lifecycle receipt"
    assert layout.credential_receipt.read_bytes() == b"old credential receipt"
    assert layout.provenance_receipt.read_bytes() == b"old provenance receipt"


def test_ambiguous_provenance_status_is_not_accepted(transaction):
    installer, layout, _, _ = transaction
    installer.install(provenance_consent=True)
    original = layout.provenance_receipt.read_text()
    layout.provenance_receipt.write_text('{"feature":"credential_changes",' + original[1:])
    assert installer.provenance_status()[0] is False


def test_disable_reports_manual_recovery_if_receipt_restore_also_fails(transaction, monkeypatch):
    installer, layout, _, _ = transaction
    original = installer._run

    def fail(argv, **kwargs):
        if argv[0] in {"sync", "install"}:
            raise InstallError("injected restore failure")
        return original(argv, **kwargs)

    monkeypatch.setattr(installer, "_run", fail)
    with pytest.raises(InstallError, match="manual recovery"):
        installer.disable_provenance()
    assert not layout.provenance_receipt.exists()
    assert layout.target.read_bytes() == b"old helper"
    assert layout.credential_receipt.read_bytes() == b"old credential receipt"


def test_disable_refuses_missing_sync_before_any_receipt_mutation(transaction, monkeypatch):
    installer, layout, calls, _ = transaction
    monkeypatch.setattr(installer._runner, "executable_exists", lambda name: name != "sync")
    with pytest.raises(InstallError, match="sync"):
        installer.disable_provenance()
    assert calls == []
    assert layout.provenance_receipt.read_bytes() == b"old provenance receipt"
