import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest

from aegisx_agent.config import AgentSettings
from aegisx_agent.realtime.coordinator import RealtimeMode
from aegisx_agent.realtime.install_state import (
    CONSENT_RECEIPT_VERSION,
    load_consent_receipt,
    resolve_realtime_mode,
)


def test_high_volume_observations_are_disabled_by_default() -> None:
    settings = AgentSettings(_env_file=None)

    assert settings.emit_process_resource_usage is False
    assert settings.emit_network_snapshot_observations is False


def test_exec_provenance_defaults_off_and_parses_independent_setting(monkeypatch) -> None:
    monkeypatch.delenv("AEGISX_EXEC_PROVENANCE", raising=False)
    assert AgentSettings(_env_file=None).exec_provenance is False
    monkeypatch.setenv("AEGISX_EXEC_PROVENANCE", "true")
    assert AgentSettings(_env_file=None).exec_provenance is True
    assert AgentSettings(_env_file=None).credential_telemetry is False


def test_high_volume_observations_can_be_enabled_from_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AEGISX_EMIT_PROCESS_RESOURCE_USAGE", "true")
    monkeypatch.setenv("AEGISX_EMIT_NETWORK_SNAPSHOT_OBSERVATIONS", "true")

    settings = AgentSettings(_env_file=None)

    assert settings.emit_process_resource_usage is True
    assert settings.emit_network_snapshot_observations is True


def test_local_telemetry_quota_defaults_to_256_mib() -> None:
    settings = AgentSettings(_env_file=None)

    assert settings.local_telemetry_max_bytes == 256 * 1024 * 1024


@pytest.mark.parametrize("value", [64 * 1024 * 1024, 10 * 1024 * 1024 * 1024])
def test_local_telemetry_quota_accepts_documented_boundaries(
    value: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGISX_LOCAL_TELEMETRY_MAX_BYTES", str(value))

    assert AgentSettings(_env_file=None).local_telemetry_max_bytes == value


@pytest.mark.parametrize("value", [64 * 1024 * 1024 - 1, 10 * 1024 * 1024 * 1024 + 1])
def test_local_telemetry_quota_rejects_values_outside_boundaries(
    value: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGISX_LOCAL_TELEMETRY_MAX_BYTES", str(value))

    with pytest.raises(ValueError):
        AgentSettings(_env_file=None)


def test_realtime_defaults_off_without_consent() -> None:
    settings = AgentSettings(_env_file=None)

    assert settings.realtime_mode is RealtimeMode.OFF
    assert resolve_realtime_mode(settings, None) is RealtimeMode.OFF


@pytest.mark.parametrize("mode", ["off", "auto", "required"])
def test_realtime_mode_accepts_only_documented_values(
    mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGISX_REALTIME_MODE", mode)

    assert AgentSettings(_env_file=None).realtime_mode.value == mode


def test_realtime_numeric_bounds_and_power_of_two_ring() -> None:
    lower = AgentSettings(
        _env_file=None,
        ebpf_ring_bytes=1024 * 1024,
        ebpf_heartbeat_seconds=1,
        ebpf_start_timeout_seconds=2,
        realtime_restart_max_seconds=30,
    )
    upper = AgentSettings(
        _env_file=None,
        ebpf_ring_bytes=64 * 1024 * 1024,
        ebpf_heartbeat_seconds=30,
        ebpf_start_timeout_seconds=60,
        realtime_restart_max_seconds=3600,
    )

    assert lower.ebpf_ring_bytes == 1024 * 1024
    assert upper.ebpf_ring_bytes == 64 * 1024 * 1024
    with pytest.raises(ValueError):
        AgentSettings(_env_file=None, ebpf_ring_bytes=3 * 1024 * 1024)


def test_realtime_helper_path_must_be_absolute_and_not_a_symlink(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        AgentSettings(_env_file=None, ebpf_helper_path=Path("relative-helper"))

    target = tmp_path / "helper"
    target.write_bytes(b"helper")
    link = tmp_path / "helper-link"
    link.symlink_to(target)
    with pytest.raises(ValueError):
        AgentSettings(_env_file=None, ebpf_helper_path=link)


def test_auto_requires_a_valid_versioned_consent_receipt(tmp_path: Path) -> None:
    receipt_path = tmp_path / "realtime-consent.json"
    helper_path = tmp_path / "aegisx-ebpf-helper"
    helper_path.write_bytes(b"verified helper")
    receipt_path.write_text(
        json.dumps(
            {
                "version": CONSENT_RECEIPT_VERSION,
                "consented_at": datetime(2026, 9, 28, tzinfo=UTC).isoformat(),
                "helper_path": str(helper_path),
                "helper_sha256": sha256(b"verified helper").hexdigest(),
            }
        ),
        encoding="utf-8",
    )

    receipt = load_consent_receipt(receipt_path)
    auto = AgentSettings(
        _env_file=None,
        realtime_mode="auto",
        ebpf_helper_path=helper_path,
    )
    off = AgentSettings(_env_file=None, realtime_mode="off")
    required = AgentSettings(_env_file=None, realtime_mode="required")

    assert receipt is not None
    assert resolve_realtime_mode(auto, receipt) is RealtimeMode.AUTO
    assert resolve_realtime_mode(off, receipt) is RealtimeMode.OFF
    assert resolve_realtime_mode(required, None) is RealtimeMode.REQUIRED

    helper_path.write_bytes(b"tampered")
    assert resolve_realtime_mode(auto, receipt) is RealtimeMode.OFF


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"version": 999},
        {
            "version": CONSENT_RECEIPT_VERSION,
            "consented_at": "not-a-date",
            "helper_path": "/opt/aegisx/helper",
            "helper_sha256": "not-a-hash",
        },
    ],
)
def test_invalid_consent_receipt_fails_closed(tmp_path: Path, payload: dict[str, object]) -> None:
    receipt_path = tmp_path / "realtime-consent.json"
    receipt_path.write_text(json.dumps(payload), encoding="utf-8")

    assert load_consent_receipt(receipt_path) is None
    auto = AgentSettings(_env_file=None, realtime_mode="auto")
    assert resolve_realtime_mode(auto, None) is RealtimeMode.OFF
