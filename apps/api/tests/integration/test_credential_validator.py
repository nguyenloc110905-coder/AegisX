import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[4] / "scripts/validate-credentials-safely.py"


def validator():
    spec = importlib.util.spec_from_file_location("credential_validator", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_validator_refuses_daily_host_even_with_matching_machine_flag(tmp_path, monkeypatch):
    module = validator()
    machine = tmp_path / "machine-id"
    machine.write_text("a" * 32)
    monkeypatch.setattr(module.os, "getuid", lambda: 1000)
    monkeypatch.setattr(
        module.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=1)
    )
    with pytest.raises(RuntimeError, match="virtual machine"):
        module.assert_vm_authorization("a" * 32, machine_path=machine)


def test_validator_refuses_missing_feature_consent_before_capture(tmp_path):
    module = validator()
    with pytest.raises((RuntimeError, OSError)):
        module.validate_consent(tmp_path)


@pytest.mark.parametrize(
    "report",
    [
        {"backend_accepted_events": 10},
        {"native_credential_capture": True, "protocol_version": 1},
        {"credential_coverage": "active", "lifecycle_healthy": True},
        {"native_credential_capture": True, "protocol_version": 2, "credential_coverage": "failed"},
    ],
)
def test_backend_synthetic_or_lifecycle_health_cannot_count_as_native_proof(report):
    with pytest.raises(RuntimeError, match="native"):
        validator().validate_native_report(report, fixture_pid=42)


def test_validator_never_accepts_root_python(monkeypatch):
    module = validator()
    monkeypatch.setattr(module.os, "getuid", lambda: 0)
    with pytest.raises(RuntimeError, match="ordinary"):
        module.assert_vm_authorization("a" * 32)
