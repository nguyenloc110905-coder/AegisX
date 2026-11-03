"""Explicit disposable-VM product CLI proof; administrator setup is external.

The caller must authenticate sudo in the same TTY before pytest. This test never
creates accounts, changes policy, reads passwords or runs Python as root.
"""

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import time
from pathlib import Path

import pytest

from aegisx_launcher.installer import default_state_directory
from aegisx_launcher.state import LauncherState

ROOT = Path(__file__).parents[3]
HELPER = Path("/usr/libexec/aegisx/aegisx-ebpf-helper")


@pytest.mark.skipif(
    not os.getenv("AEGISX_NATIVE_PROVENANCE_INSTALL_VM_ID"),
    reason="requires authorized installer VM, separate admin account and sudo authentication",
)
def test_native_cli_consent_matrix_rollback_lock_and_agent_guard() -> None:
    assert os.getuid() == os.geteuid() != 0
    module_spec = importlib.util.spec_from_file_location(
        "installer_vm_authorization", ROOT / "scripts/validate-exec-provenance-safely.py"
    )
    validator = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(validator)
    validator.authorize(os.environ["AEGISX_NATIVE_PROVENANCE_INSTALL_VM_ID"])
    sudo = subprocess.run(
        ["/usr/bin/sudo", "-n", "-v"], capture_output=True, check=False, timeout=5
    )
    assert sudo.returncode == 0, "authenticate sudo in this same TTY before the test"
    report_path = Path(os.environ["AEGISX_NATIVE_PROVENANCE_INSTALL_REPORT"])
    validator.check_output(report_path)
    started = time.monotonic()
    executable = ROOT / "tools/launcher/.venv/bin/aegisx"
    agent_python = ROOT / "apps/agent/.venv/bin/python"
    state = default_state_directory()
    provenance = Path("/var/lib/aegisx/consent") / str(os.getuid()) / "exec-provenance-consent.json"
    candidate = ROOT / "components/ebpf-helper/target/release/aegisx-ebpf-helper"
    digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
    checks = []

    def cli(command, expected=0):
        assert time.monotonic() - started < 150
        result = subprocess.run(  # noqa: S603
            [str(executable), command, "--yes"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=65,
        )
        assert result.returncode == expected, (
            command,
            result.returncode,
            result.stdout,
            result.stderr,
        )
        checks.append({"command": command, "returncode": result.returncode})
        return result

    def snapshot():
        files = (
            ROOT / ".env",
            state / "realtime-consent.json",
            state / "credentials-consent.json",
            provenance,
        )
        return {
            "files": [(str(path), path.read_bytes() if path.exists() else None) for path in files],
            "helper": HELPER.read_bytes(),
            "capability": os.getxattr(HELPER, "security.capability"),
        }

    def guard(expected_provenance, expected_credentials):
        code = (
            "import json,os; from pathlib import Path; "
            "from aegisx_agent.config import AgentSettings; "
            "from aegisx_agent.realtime.install_state import "
            "CredentialConsentReceipt,resolve_credential_capture,resolve_provenance_capture; "
            "settings=AgentSettings(_env_file=Path('.env')); "
            f"path=Path({str(state / 'credentials-consent.json')!r}); "
            "receipt=CredentialConsentReceipt.model_validate_json(path.read_bytes()) "
            "if path.exists() else None; "
            "print(json.dumps({'uid':os.getuid(),'provenance':resolve_provenance_capture(settings),"
            "'credentials':resolve_credential_capture(settings,receipt)}))"
        )
        result = subprocess.run(  # noqa: S603
            [str(agent_python), "-I", "-B", "-c", code],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {
            "uid": os.getuid(),
            "provenance": expected_provenance,
            "credentials": expected_credentials,
        }
        if expected_provenance:
            info = provenance.lstat()
            assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
            assert json.loads(provenance.read_bytes())["helper_sha256"] == digest
        assert HELPER.lstat().st_uid == 0 and not HELPER.lstat().st_mode & 0o6022
        assert hashlib.sha256(HELPER.read_bytes()).hexdigest() == digest

    cli("provenance-disable")
    cli("credentials-disable")
    guard(False, False)
    cli("credentials-enable")
    guard(False, True)
    credential_bytes = (state / "credentials-consent.json").read_bytes()
    cli("provenance-enable")
    guard(True, True)
    assert (state / "credentials-consent.json").read_bytes() == credential_bytes
    provenance_bytes = provenance.read_bytes()
    cli("credentials-disable")
    guard(True, False)
    assert provenance.read_bytes() == provenance_bytes
    cli("credentials-enable")
    guard(True, True)
    assert provenance.read_bytes() == provenance_bytes

    before = snapshot()
    proof = ROOT / "scripts/test-provenance-support.py"
    original_proof = proof.read_bytes()
    try:
        proof.write_bytes(b"raise SystemExit(17)\n")
        result = cli("provenance-enable", expected=1)
        assert "provenance self-test" in result.stdout
        assert snapshot() == before
        assert not HELPER.with_name("." + HELPER.name + ".installing").exists()
        assert not HELPER.with_name("." + HELPER.name + ".previous").exists()
    finally:
        proof.write_bytes(original_proof)
    with LauncherState.default():
        cli("provenance-disable", expected=3)
        assert snapshot() == before

    # Test the installed path, not a root-admin-staged /opt test helper.
    native = subprocess.run(  # noqa: S603
        [str(agent_python), "-I", "-B", str(proof), str(HELPER)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=25,
    )
    assert native.returncode == 0, native.stdout
    guard(True, True)
    cli("provenance-disable")
    cli("credentials-disable")
    guard(False, False)
    descriptor = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(
            {
                "uid": os.getuid(),
                "helper_sha256": digest,
                "sudo_cached_authorization": True,
                "all_four_independent_combinations": True,
                "credential_receipt_preserved": True,
                "provenance_receipt_preserved": True,
                "proof_failure_rollback_exact": True,
                "active_worker_lock_refused": True,
                "installed_native_proof": True,
                "real_agent_guard": True,
                "both_features_disabled_at_end": True,
                "commands": checks,
                "scope": "external PAM preauth; interactive password prompt not automated",
            },
            stream,
            indent=2,
        )
