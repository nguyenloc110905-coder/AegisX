"""Opt-in native source/journal acceptance; never runs on an unmarked daily host."""

import hashlib
import json
import os
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx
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
    external_device_id = "disposable-credential-agent-test-" + str(uuid4())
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
    local_latencies_ms = []
    health_count = 0
    trigger = Path.home() / "credential-lab/trigger"
    assert not trigger.exists()
    deadline = time.monotonic() + 15
    try:
        while time.monotonic() < deadline:
            message = await source.receive()
            event = None
            if isinstance(message, CredentialMessage):
                event = normalize_credential_record(external_device_id, message.record, anchor)
                captured.append(event)
                local_latencies_ms.append(
                    (
                        time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                        - message.record.kernel_event_time_ns
                    )
                    / 1_000_000
                )
            elif isinstance(message, LifecycleMessage):
                event = normalize_kernel_record(external_device_id, message.record, anchor)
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
        api_url = os.getenv("AEGISX_NATIVE_CREDENTIAL_TEST_API_URL")
        report_path = os.getenv("AEGISX_NATIVE_CREDENTIAL_REPORT")
        if api_url:
            assert api_url in {"http://10.0.2.2:58038", "http://127.0.0.1:58038"}
            queued = await reopened.peek(10000)
            assert queued
            # Real refused connection, not a fake HTTP success or in-memory queue.
            async with httpx.AsyncClient(timeout=0.5, trust_env=False) as unavailable:
                with pytest.raises(httpx.TransportError):
                    await unavailable.post(
                        "http://127.0.0.1:1/api/v1/telemetry/events",
                        json={"events": [queued[0].model_dump(mode="json")]},
                    )
            assert await reopened.count() == before
            delivery_ms = []
            async with httpx.AsyncClient(base_url=api_url, timeout=10, trust_env=False) as client:
                registered = await client.post(
                    "/api/v1/devices/register",
                    json={
                        "external_id": external_device_id,
                        "name": "Authorized native credential acceptance",
                        "os": "Linux",
                        "os_version": "Fedora44 disposable VM",
                        "kernel": os.uname().release,
                        "architecture": os.uname().machine,
                    },
                )
                assert registered.status_code == 201
                headers = {"Authorization": "Bearer " + registered.json()["token"]}
                for offset in range(0, len(queued), 100):
                    batch = queued[offset : offset + 100]
                    body = {"events": [event.model_dump(mode="json") for event in batch]}
                    start = time.monotonic()
                    response = await client.post(
                        "/api/v1/telemetry/events", headers=headers, json=body
                    )
                    delivery_ms.append((time.monotonic() - start) * 1000)
                    assert response.status_code == 202, response.text
                    assert response.json() == {"accepted": len(batch), "duplicates": 0}
                    await reopened.acknowledge([event.id for event in batch])
                    replay = await client.post(
                        "/api/v1/telemetry/events", headers=headers, json=body
                    )
                    assert replay.json() == {"accepted": 0, "duplicates": len(batch)}
                assert await reopened.count() == 0
            assert report_path
            report = {
                "native_credential_capture": True,
                "protocol_version": 2,
                "credential_coverage": "active",
                "lost": 0,
                "capture_errors": 0,
                "fixture_pid": fixture_pid,
                "credential_events": [event.model_dump(mode="json") for event in captured],
                "main_transitions": main,
                "nonleader_observed": True,
                "journal_reopen_exact": True,
                "local_replay_idempotent": True,
                "offline_refusal_preserved": True,
                "backend_replay_idempotent": True,
                "pending_after_delivery": 0,
                "backend_device_id": registered.json()["device"]["id"],
                "backend_accepted_events": len(queued),
                "local_capture_latency_ms": local_latencies_ms,
                "ingestion_http_round_trip_ms": delivery_ms,
                "backend_detection_audit": "requires separate read-only PostgreSQL assertion",
            }
            descriptor = os.open(
                report_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
            )
            with os.fdopen(descriptor, "w") as stream:
                json.dump(report, stream, indent=2)
    finally:
        await reopened.close()
