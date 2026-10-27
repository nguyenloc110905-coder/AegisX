"""Opt-in native source/journal acceptance; never runs on an unmarked daily host."""

import hashlib
import json
import os
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aegisx_agent.config import AgentSettings
from aegisx_agent.outbox import AsyncLocalTelemetryStore
from aegisx_agent.realtime.credentials import normalize_credential_record
from aegisx_agent.realtime.install_state import CredentialConsentReceipt, resolve_credential_capture
from aegisx_agent.realtime.normalization import ClockAnchor, normalize_kernel_record
from aegisx_agent.realtime.protocol import CredentialMessage, HealthMessage, LifecycleMessage
from aegisx_agent.realtime.source import RealtimeProcessSource


@pytest.mark.asyncio
@pytest.mark.skipif(
    not os.getenv("AEGISX_NATIVE_CREDENTIAL_VM_ID"), reason="requires authorized disposable VM"
)
async def test_native_mixed_stream_is_durable_and_reopens_exactly(tmp_path: Path) -> None:
    assert os.getuid() != 0
    assert (
        Path("/etc/machine-id").read_text().strip() == os.environ["AEGISX_NATIVE_CREDENTIAL_VM_ID"]
    )
    assert "disposable=true" in Path("/etc/aegisx-disposable-lab").read_text()
    assert (
        subprocess.run(
            ["/usr/bin/systemd-detect-virt", "--vm"], capture_output=True, check=False
        ).returncode
        == 0
    )
    fixture_pid = int(os.environ["AEGISX_NATIVE_CREDENTIAL_FIXTURE_PID"])
    helper = Path("/usr/libexec/aegisx/aegisx-ebpf-helper")
    settings = AgentSettings(_env_file=None, realtime_mode="required", credential_telemetry=True)
    assert not resolve_credential_capture(settings, None)
    receipt = CredentialConsentReceipt.model_validate_json(
        json.dumps(
            {
                "version": 1,
                "feature": "credential_changes",
                "consented_at": datetime.now(UTC).isoformat(),
                "helper_path": str(helper),
                "helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
            }
        )
    )
    assert resolve_credential_capture(settings, receipt)
    path = tmp_path / "native-journal.sqlite3"
    store = await AsyncLocalTelemetryStore.open(path, max_events=10000)
    source = await RealtimeProcessSource.launch(helper, heartbeat_seconds=1, credentials=True)
    anchor = ClockAnchor(time.clock_gettime_ns(time.CLOCK_BOOTTIME), datetime.now(UTC))
    captured = []
    health_count = 0
    trigger = Path.home() / "credential-lab/trigger"
    assert not trigger.exists()
    deadline = time.monotonic() + 15
    try:
        while time.monotonic() < deadline:
            message = await source.receive()
            event = None
            if isinstance(message, CredentialMessage):
                event = normalize_credential_record(
                    "disposable-credential-agent-test", message.record, anchor
                )
                captured.append(event)
            elif isinstance(message, LifecycleMessage):
                event = normalize_kernel_record(
                    "disposable-credential-agent-test", message.record, anchor
                )
            elif isinstance(message, HealthMessage):
                assert message.lost == 0 and message.credentials.state == "active"
                assert message.credentials.capture_errors == message.credentials.lost == 0
                health_count += 1
                if health_count == 1:
                    trigger.touch(mode=0o600, exist_ok=False)
            else:
                raise AssertionError("unexpected native helper message")
            if event is not None:
                await store.enqueue_batch([event])
                assert any(item.id == event.id for item in await store.peek(10000))
            await source.acknowledge(message.sequence)
            if health_count >= 4:
                break
        assert health_count >= 4
        target = [e for e in captured if e.data["pid"] == fixture_pid]
        main = [
            (e.data["before"]["euid"], e.data["after"]["euid"])
            for e in target
            if e.data["tid"] == fixture_pid
        ]
        assert main == [(0, 1000), (1000, 0)]
        assert any(e.data["tid"] != fixture_pid for e in target)
        await source.stop()
    finally:
        await source.close()
        await store.close()
    reopened = await AsyncLocalTelemetryStore.open(path, max_events=10000)
    try:
        persisted = {event.id: event for event in await reopened.peek(10000)}
        for event in captured:
            assert persisted[event.id] == event
        before = await reopened.count()
        await reopened.enqueue_batch(captured)
        assert await reopened.count() == before
    finally:
        await reopened.close()
