import os
import sys
from pathlib import Path

import pytest
from test_installer import _layout

from aegisx_launcher.commands import CommandResult, CommandRunner
from aegisx_launcher.installer import InstallError, RealtimeInstaller


@pytest.mark.parametrize("failure", ["proof", "receipt", "cleanup"])
def test_credential_install_failure_restores_binary_and_both_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    layout = _layout(tmp_path)
    credential_proof = layout.proof.with_name("test-credential-support.py")
    credential_proof.write_text("raise SystemExit(0)\n")
    credential_proof.chmod(0o755)
    layout.target.parent.mkdir()
    layout.target.write_bytes(b"previous helper")
    layout.receipt.parent.mkdir()
    layout.receipt.write_bytes(b"previous lifecycle receipt")
    layout.credential_receipt.write_bytes(b"previous credential receipt")
    delegate = CommandRunner()
    proof_calls = []

    class Runner:
        def executable_exists(self, executable):
            return True

        def run(self, argv, *, cwd, timeout=None):
            if argv[0] == "setcap":
                return CommandResult(argv, 0, "", "")
            if argv[0] == "getcap":
                return CommandResult(argv, 0, f"{argv[-1]} cap_bpf,cap_perfmon=ep\n", "")
            if argv[0] == sys.executable:
                proof_calls.append(argv)
                if failure == "proof":
                    return CommandResult(argv, 1, "", "credential proof failure")
            if failure == "cleanup" and argv == ("rm", "-f", str(layout.backup)):
                return CommandResult(argv, 1, "", "cleanup failure")
            return delegate.run(argv, cwd=cwd, timeout=timeout)

    replace = os.replace
    injected = False

    def fail_replace(source, target):
        nonlocal injected
        if failure == "receipt" and Path(target) == layout.credential_receipt and not injected:
            injected = True
            raise OSError("credential receipt failure")
        return replace(source, target)

    monkeypatch.setattr("aegisx_launcher.installer.os.replace", fail_replace)
    installer = RealtimeInstaller(tmp_path, layout=layout, runner=Runner(), elevated_prefix=())
    with pytest.raises(InstallError):
        installer.install(credential_consent=True)
    assert proof_calls
    assert layout.target.read_bytes() == b"previous helper"
    assert layout.receipt.read_bytes() == b"previous lifecycle receipt"
    assert layout.credential_receipt.read_bytes() == b"previous credential receipt"
