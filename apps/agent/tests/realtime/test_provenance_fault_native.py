"""Fault ELFs are separate test-only builds, never product install candidates."""

import asyncio
import hashlib
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aegisx_agent.outbox import AsyncLocalTelemetryStore
from aegisx_agent.realtime.normalization import ClockAnchor, normalize_kernel_record
from aegisx_agent.realtime.protocol import HealthMessage, LifecycleMessage
from aegisx_agent.realtime.source import RealtimeProcessSource

from .test_provenance_native import script


@pytest.mark.asyncio
@pytest.mark.skipif(
    not os.getenv("AEGISX_NATIVE_PROVENANCE_VM_ID")
    or os.getenv("AEGISX_NATIVE_PROVENANCE_FAULTS") != "1",
    reason="requires authorized VM and separately built native fault artifacts",
)
async def test_native_partial_read_and_load_failure_preserve_lifecycle(tmp_path):
    validator = script("validate-exec-provenance-safely")
    proof = script("test-provenance-support")
    validator.authorize(os.environ["AEGISX_NATIVE_PROVENANCE_VM_ID"])
    output = Path(os.environ["AEGISX_NATIVE_PROVENANCE_FAULT_REPORT"])
    validator.check_output(output)
    results = []
    for fault in ("read-fault", "load-fault"):
        for credentials in (False, True):
            helper = Path("/opt/aegisx-provenance-lab") / (fault + "-helper")
            proof.validate_helper(helper)
            source = await RealtimeProcessSource.launch(
                helper,
                heartbeat_seconds=1,
                credentials=credentials,
                provenance_requested=True,
            )
            state = "active" if fault == "read-fault" else "unavailable"
            assert source.hello.provenance.state == state
            if fault == "load-fault":
                assert source.hello.provenance.capture_mode == "legacy"
                assert source.hello.provenance.reason == "unsupported"
            store_path = tmp_path / f"{fault}-{credentials}.sqlite3"
            store = await AsyncLocalTelemetryStore.open(store_path, max_events=10000)
            anchor = ClockAnchor(time.clock_gettime_ns(time.CLOCK_BOOTTIME), datetime.now(UTC))
            subject = None
            matched = []
            last_health = None
            after_match = 0
            try:
                async with asyncio.timeout(15):
                    while after_match < 2:
                        message = await asyncio.wait_for(source.receive(), 4)
                        if isinstance(message, LifecycleMessage):
                            event = normalize_kernel_record(
                                "owned-fault-proof", message.record, anchor
                            )
                            await store.enqueue_batch([event])
                            assert any(row.id == event.id for row in await store.peek(10000))
                            if (
                                subject is not None
                                and event.event_type == "process.exec_observed"
                                and event.data["pid"] == subject.pid
                            ):
                                matched.append(event)
                        elif isinstance(message, HealthMessage):
                            last_health = message
                            assert message.lost == 0 and message.provenance.state == state
                            assert proof.dropped_capabilities(source._process.pid)
                            if credentials:
                                assert message.credentials.state == "active"
                            if subject is None:
                                subject = await asyncio.create_subprocess_exec(
                                    "/usr/bin/true",
                                    env={},
                                    stdin=asyncio.subprocess.DEVNULL,
                                    stdout=asyncio.subprocess.DEVNULL,
                                    stderr=asyncio.subprocess.DEVNULL,
                                )
                            elif matched:
                                after_match += 1
                        else:
                            raise AssertionError("unexpected fault-proof message")
                        await source.acknowledge(message.sequence)
                    assert await asyncio.wait_for(subject.wait(), 3) == 0
                    assert len(matched) == 1, "fallback must not attach duplicate lifecycle hooks"
                    metadata = matched[0].data["exec_file_provenance"]
                    assert metadata == {
                        "version": 2,
                        "state": "unknown" if fault == "read-fault" else "unavailable",
                        "reason": "read_failure"
                        if fault == "read-fault"
                        else "feature_unavailable",
                        "capture_method": "sched_process_exec_bprm_file",
                        "scope": "final_bprm_file",
                        "identity_scope": "kernel_inode_superblock",
                    }
                    if fault == "read-fault":
                        assert last_health.provenance.unknown > 0
                        assert last_health.provenance.available == 0
                    else:
                        assert last_health.provenance.attempted == 0
                    await source.stop()
            finally:
                if subject is not None and subject.returncode is None:
                    subject.kill()
                    await subject.wait()
                await source.close()
                await store.close()
            reopened = await AsyncLocalTelemetryStore.open(store_path, max_events=10000)
            try:
                assert matched[0] in await reopened.peek(10000)
            finally:
                await reopened.close()
            results.append(
                {
                    "fault": fault,
                    "credentials": credentials,
                    "helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
                    "metadata": metadata,
                    "exactly_one_exec": True,
                    "reopened_exact": True,
                }
            )
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(
            {"results": results, "scope": "fault injection, not another kernel's BTF proof"}, stream
        )
