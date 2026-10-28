import json
import struct
from pathlib import Path

import pytest

from aegisx_agent.config import AgentSettings
from aegisx_agent.realtime.install_state import (
    _exact_credential_capabilities,
    load_credential_consent_receipt,
    resolve_credential_capture,
)


@pytest.mark.parametrize(
    "invalid",
    [
        {"feature": None},
        {"feature": "process_lifecycle"},
        {"version": True},
        {"helper_sha256": "wrong"},
        {"helper_path": "relative"},
        {"consented_at": "2026-10-28T00:00:00"},
    ],
)
def test_invalid_or_lifecycle_only_receipt_cannot_authorize_credentials(
    tmp_path: Path, invalid: dict
) -> None:
    payload = {
        "version": 1,
        "feature": "credential_changes",
        "consented_at": "2026-10-28T00:00:00Z",
        "helper_path": "/usr/libexec/aegisx/aegisx-ebpf-helper",
        "helper_sha256": "a" * 64,
    }
    payload.update(invalid)
    if payload["feature"] is None:
        del payload["feature"]
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(payload))
    assert load_credential_consent_receipt(path) is None


def test_feature_specific_receipt_loads_without_enabling_capture(tmp_path: Path) -> None:
    path = tmp_path / "receipt.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "feature": "credential_changes",
                "consented_at": "2026-10-28T00:00:00Z",
                "helper_path": "/usr/libexec/aegisx/aegisx-ebpf-helper",
                "helper_sha256": "a" * 64,
            }
        )
    )
    receipt = load_credential_consent_receipt(path)
    assert receipt is not None
    assert not resolve_credential_capture(AgentSettings(_env_file=None), receipt)


def test_missing_receipt_never_enables_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGISX_CREDENTIAL_TELEMETRY", "true")
    settings = AgentSettings(_env_file=None, realtime_mode="required")
    assert settings.credential_telemetry is True
    assert resolve_credential_capture(settings, None) is False


@pytest.mark.parametrize(
    "magic,low,inherit_low,high,inherit_high,allowed",
    [
        (0x02000001, 0, 0, 0xC0, 0, True),
        (0x02000000, 0, 0, 0xC0, 0, False),
        (0x02000001, 1 << 21, 0, 0xC0, 0, False),
        (0x02000001, 0, 0, 0x80, 0, False),
        (0x02000001, 0, 0, 0xC0, 0xC0, False),
        (0x04000001, 0, 0, 0xC0, 0, False),
    ],
)
def test_capability_ceiling_is_exact(
    magic: int, low: int, inherit_low: int, high: int, inherit_high: int, allowed: bool
) -> None:
    raw = struct.pack("<IIIII", magic, low, inherit_low, high, inherit_high)
    assert _exact_credential_capabilities(raw) is allowed


def test_capability_rootid_and_length_cannot_be_ignored() -> None:
    v3 = struct.pack("<IIIIII", 0x03000001, 0, 0, 0xC0, 0, 0)
    assert _exact_credential_capabilities(v3)
    assert not _exact_credential_capabilities(v3[:-4] + struct.pack("<I", 1000))
    assert not _exact_credential_capabilities(b"")
    assert not _exact_credential_capabilities(v3 + b"extra")
