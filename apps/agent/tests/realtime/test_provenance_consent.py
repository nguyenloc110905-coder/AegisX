"""Independent consent must authorize exact helper bytes, never merely a flag."""

import asyncio
import hashlib
import json
import os
import struct
import tempfile
from pathlib import Path

import pytest

from aegisx_agent.config import AgentSettings
from aegisx_agent.realtime import install_state


def resolve(settings):
    assert hasattr(install_state, "resolve_provenance_capture"), (
        "independent provenance gate missing"
    )
    return install_state.resolve_provenance_capture(settings)


def root_metadata(info: os.stat_result) -> os.stat_result:
    values = list(info)
    values[4] = 0
    return os.stat_result(values)


@pytest.fixture
def installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    helper = tmp_path / "helper"
    helper.write_bytes(b"exact helper artifact")
    helper.chmod(0o755)
    receipt = tmp_path / "exec-provenance-consent.json"
    payload = {
        "version": 1,
        "feature": "exec_file_provenance",
        "consented_at": "2026-10-31T00:00:00Z",
        "helper_path": str(helper),
        "helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
    }
    receipt.write_text(json.dumps(payload))
    receipt.chmod(0o644)
    # Only root ownership and capability xattrs need an OS-boundary double.
    # File opens, hashes, modes, symlink rejection and JSON parsing remain real.
    original_lstat, original_fstat = Path.lstat, os.fstat

    def parent_info(path):
        info = root_metadata(original_lstat(path))
        if path == Path(tempfile.gettempdir()):
            # Production uses /var/lib, never world-writable /tmp. Attest only
            # this fixture ancestor as a protected directory; all fixture modes
            # below it remain real so writable-path mutations still fail.
            values = list(info)
            values[0] &= ~0o022
            info = os.stat_result(values)
        return info

    monkeypatch.setattr(Path, "lstat", parent_info)
    monkeypatch.setattr(os, "fstat", lambda fd: root_metadata(original_fstat(fd)))
    monkeypatch.setattr(
        os, "getxattr", lambda *args: struct.pack("<IIIII", 0x02000001, 0, 0, 0xC0, 0)
    )
    monkeypatch.setattr(install_state, "provenance_receipt_path", lambda: receipt, raising=False)
    settings = AgentSettings(
        _env_file=None, ebpf_helper_path=helper, realtime_mode="required", exec_provenance=True
    )
    return settings, helper, receipt, payload, original_lstat, original_fstat


@pytest.mark.parametrize(
    "provenance,credentials", [(False, False), (False, True), (True, False), (True, True)]
)
def test_independent_capture_setting_does_not_inherit_credential_consent(
    installed, provenance, credentials
) -> None:
    settings, *_ = installed
    settings = settings.model_copy(
        update={"exec_provenance": provenance, "credential_telemetry": credentials}
    )
    assert resolve(settings) is provenance


def test_missing_receipt_and_realtime_off_cannot_enable_provenance(installed) -> None:
    settings, _, receipt, *_ = installed
    assert not resolve(
        settings.model_copy(update={"realtime_mode": install_state.RealtimeMode.OFF})
    )
    receipt.unlink()
    assert not resolve(settings)


@pytest.mark.parametrize(
    "change",
    [
        {"feature": "credential_changes"},
        {"feature": "process_lifecycle"},
        {"version": True},
        {"version": 1.0},
        {"version": 2},
        {"helper_path": "/another/helper"},
        {"helper_sha256": "0" * 64},
        {"consented_at": "2026-10-31T00:00:00"},
        {"extra": "denied"},
    ],
)
def test_invalid_or_stale_receipt_does_not_authorize_capture(installed, change) -> None:
    settings, _, receipt, payload, *_ = installed
    receipt.write_text(json.dumps({**payload, **change}))
    assert not resolve(settings)


@pytest.mark.parametrize("target", ["helper", "receipt", "parent"])
def test_writable_trust_path_is_rejected(installed, target) -> None:
    settings, helper, receipt, *_ = installed
    path = helper if target == "helper" else receipt if target == "receipt" else helper.parent
    path.chmod(0o777)
    assert not resolve(settings)


@pytest.mark.parametrize("target", ["helper", "receipt"])
def test_user_owned_trust_file_is_rejected(installed, monkeypatch, target) -> None:
    settings, helper, receipt, _, _, original_fstat = installed
    rejected_inode = (helper if target == "helper" else receipt).stat().st_ino

    def info(fd):
        real = original_fstat(fd)
        if real.st_ino == rejected_inode:
            values = list(real)
            values[4] = 1000
            return os.stat_result(values)
        return root_metadata(real)

    monkeypatch.setattr(os, "fstat", info)
    assert not resolve(settings)


@pytest.mark.parametrize("target", ["helper", "receipt"])
def test_symlink_cannot_substitute_trust_file(installed, target) -> None:
    settings, helper, receipt, *_ = installed
    path = helper if target == "helper" else receipt
    original = path.with_suffix(".old")
    path.rename(original)
    path.symlink_to(original)
    assert not resolve(settings)


@pytest.mark.parametrize(
    "caps",
    [
        b"",
        struct.pack("<IIIII", 0x02000001, 1 << 21, 0, 0xC0, 0),
        struct.pack("<IIIII", 0x02000001, 0, 0, 0x80, 0),
    ],
)
def test_capability_mismatch_cannot_authorize_provenance(installed, monkeypatch, caps) -> None:
    settings, *_ = installed
    monkeypatch.setattr(os, "getxattr", lambda *args: caps)
    assert not resolve(settings)


def test_helper_replacement_invalidates_existing_receipt(installed) -> None:
    settings, helper, *_ = installed
    helper.write_bytes(b"different artifact")
    assert not resolve(settings)


def test_oversized_or_nonregular_receipt_is_rejected_without_blocking(installed) -> None:
    settings, _, receipt, *_ = installed
    receipt.write_bytes(b"x" * 4097)
    assert not resolve(settings)
    receipt.unlink()
    os.mkfifo(receipt)
    assert not resolve(settings)


@pytest.mark.parametrize("mode", [0o4755, 0o2755, 0o644])
def test_helper_cannot_gain_setid_privileges_or_be_nonexecutable(installed, mode) -> None:
    settings, helper, *_ = installed
    helper.chmod(mode)
    assert not resolve(settings)


def test_receipt_location_is_per_real_uid_and_not_redirected_by_user_state(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setattr(os, "getuid", lambda: 1234)
    monkeypatch.setenv("AEGISX_AGENT_STATE_DIR", str(tmp_path / "forged-state"))
    assert hasattr(install_state, "provenance_receipt_path")
    assert install_state.provenance_receipt_path() == Path(
        "/var/lib/aegisx/consent/1234/exec-provenance-consent.json"
    )


def test_symlink_ancestor_cannot_redirect_helper_trust(installed) -> None:
    settings, helper, receipt, payload, *_ = installed
    link = helper.parent / "linked-parent"
    link.symlink_to(helper.parent, target_is_directory=True)
    redirected = link / helper.name
    receipt.write_text(json.dumps({**payload, "helper_path": str(redirected)}))
    assert not resolve(settings.model_copy(update={"ebpf_helper_path": redirected}))


def test_rejected_receipt_does_not_leak_descriptors(installed) -> None:
    settings, _, receipt, *_ = installed
    receipt.chmod(0o666)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(100):
        assert not resolve(settings)
    assert len(os.listdir("/proc/self/fd")) == before


def test_duplicate_receipt_fields_are_ambiguous_not_last_value_wins(installed) -> None:
    settings, _, receipt, payload, *_ = installed
    encoded = json.dumps(payload)
    receipt.write_text('{"feature":"credential_changes",' + encoded[1:])
    assert not resolve(settings)


@pytest.mark.asyncio
@pytest.mark.parametrize("valid", [False, True])
async def test_service_forwards_only_verified_provenance_opt_in(
    installed, monkeypatch, valid
) -> None:
    from aegisx_agent.realtime.coordinator import CoordinatorStatus, RealtimeState
    from aegisx_agent.service import run_agent_service

    settings, _, receipt, *_ = installed
    settings = settings.model_copy(update={"state_directory": receipt.parent / "agent-state"})
    if not valid:
        receipt.unlink()
    launches = []

    async def launch(path, **kwargs):
        launches.append(kwargs)
        return object()

    class Coordinator:
        def __init__(self, *, source_factory, **kwargs):
            self.factory = source_factory
            self.status = CoordinatorStatus(RealtimeState.STARTING)

        async def run(self, stop):
            await self.factory()

    async def service_loops(settings, *, coordinator, **kwargs):
        await coordinator(asyncio.Event())

    # Replace external helper execution and long-lived scheduling, not the
    # service's real receipt loading, hash/cap checks, or option forwarding.
    monkeypatch.setattr("aegisx_agent.service.RealtimeProcessSource.launch", launch)
    monkeypatch.setattr("aegisx_agent.service.ProcessTelemetryCoordinator", Coordinator)
    monkeypatch.setattr("aegisx_agent.service.run_service_loops", service_loops)
    await run_agent_service(settings)
    assert len(launches) == 1
    assert launches[0].get("provenance_requested") is valid
    assert launches[0]["credentials"] is False
