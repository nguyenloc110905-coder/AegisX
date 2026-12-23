"""Bounded PID-reuse fixture; caller restores the disposable guest's PID limit."""

import asyncio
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
from aegisx_agent.realtime.types import KernelEventKind

from .test_provenance_native import script


@pytest.mark.asyncio
@pytest.mark.skipif(
    not os.getenv("AEGISX_NATIVE_PROVENANCE_VM_ID")
    or os.getenv("AEGISX_NATIVE_PROVENANCE_PID_REUSE") != "1",
    reason="requires authorized disposable VM with temporarily bounded PID allocator",
)
async def test_native_reused_pid_keeps_distinct_process_and_event_identity(tmp_path):
    validator = script("validate-exec-provenance-safely")
    proof = script("test-provenance-support")
    validator.authorize(os.environ["AEGISX_NATIVE_PROVENANCE_VM_ID"])
    assert Path("/proc/sys/kernel/pid_max").read_text().strip() == "1024"
    helper = Path("/opt/aegisx-provenance-lab/aegisx-ebpf-helper")
    proof.validate_helper(helper)
    output = Path(os.environ["AEGISX_NATIVE_PROVENANCE_PID_REPORT"])
    validator.check_output(output)
    descriptor = os.open("/usr/bin/true", os.O_RDONLY | os.O_CLOEXEC)
    context = proof.context_for_fd(descriptor)
    source = await RealtimeProcessSource.launch(
        helper, heartbeat_seconds=1, provenance_requested=True
    )
    path = tmp_path / "pid-reuse.sqlite3"
    store = await AsyncLocalTelemetryStore.open(path, max_events=20000)
    anchor = ClockAnchor(time.clock_gettime_ns(time.CLOCK_BOOTTIME), datetime.now(UTC))
    seen = set()
    reused = None
    child = None
    task = None
    attempts = 0
    events = []
    completed_health = 0

    async def workload():
        nonlocal reused, child, attempts
        for _ in range(4096):
            child = await asyncio.create_subprocess_exec(
                "/usr/bin/true",
                env={},
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            attempts += 1
            assert await asyncio.wait_for(child.wait(), 3) == 0
            if child.pid in seen:
                reused = child.pid
                return
            seen.add(child.pid)
        raise AssertionError("bounded workload did not observe PID reuse")

    try:
        async with asyncio.timeout(90):
            while completed_health < 2:
                message = await asyncio.wait_for(source.receive(), 5)
                if isinstance(message, LifecycleMessage):
                    event = normalize_kernel_record("owned-pid-reuse-proof", message.record, anchor)
                    await store.enqueue_batch([event])
                    if message.record.kind is KernelEventKind.EXEC:
                        events.append(event)
                elif isinstance(message, HealthMessage):
                    assert message.lost == 0 and message.provenance.state == "active"
                    assert proof.dropped_capabilities(source._process.pid)
                    if task is None:
                        task = asyncio.create_task(workload())
                    elif task.done():
                        await task
                        # Buffered HEALTH may predate the workload's completion.
                        # Do not mistake two old heartbeats for drained evidence.
                        if sum(event.data["pid"] == reused for event in events) >= 2:
                            completed_health += 1
                else:
                    raise AssertionError("unexpected PID-reuse helper message")
                await source.acknowledge(message.sequence)
            assert reused is not None
            matches = [event for event in events if event.data["pid"] == reused]
            assert len(matches) == 2
            assert len({event.id for event in matches}) == 2
            assert len({event.data["process_start_time_ns"] for event in matches}) == 2
            for event in matches:
                assert event.data["executable"] == "/usr/bin/true"
                proof.validate_context(event.data["exec_file_provenance"], context)

            async def persist_shutdown(message):
                if isinstance(message, LifecycleMessage):
                    event = normalize_kernel_record("owned-pid-reuse-proof", message.record, anchor)
                    await store.enqueue_batch([event])
                elif isinstance(message, HealthMessage):
                    assert message.lost == 0 and message.provenance.state == "active"
                else:
                    raise AssertionError("unexpected PID-reuse shutdown message")
                await source.acknowledge(message.sequence)

            await source.stop_draining(persist_shutdown)
    finally:
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if child is not None and child.returncode is None:
            child.kill()
            await child.wait()
        await source.close()
        await store.close()
        os.close(descriptor)
    reopened = await AsyncLocalTelemetryStore.open(path, max_events=20000)
    try:
        rows = {event.id: event for event in await reopened.peek(20000)}
        assert all(rows[event.id] == event for event in matches)
    finally:
        await reopened.close()
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(
            {
                "attempts": attempts,
                "reused_pid": reused,
                "lost": 0,
                "different_incarnations": True,
                "different_event_ids": True,
                "reopen_exact": True,
                "metadata_matches_preexec_oracle": True,
                "events": [event.model_dump(mode="json") for event in matches],
            },
            stream,
        )
