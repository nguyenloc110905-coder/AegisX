"""Explicit owned-VM load tests; finite sequential harmless children only."""

import asyncio
import hashlib
import json
import os
import signal
import time
from pathlib import Path

import pytest

from aegisx_agent.realtime.protocol import HealthMessage, LifecycleMessage
from aegisx_agent.realtime.source import RealtimeProcessSource
from aegisx_agent.realtime.types import KernelEventKind

from .test_provenance_native import script


@pytest.mark.asyncio
@pytest.mark.skipif(
    not os.getenv("AEGISX_NATIVE_PROVENANCE_VM_ID")
    or os.getenv("AEGISX_NATIVE_PROVENANCE_PRESSURE") != "1",
    reason="requires explicit bounded pressure consent in authorized disposable VM",
)
async def test_native_loss_is_visible_and_overhead_is_measured():
    validator = script("validate-exec-provenance-safely")
    proof = script("test-provenance-support")
    validator.authorize(os.environ["AEGISX_NATIVE_PROVENANCE_VM_ID"])
    helper = Path(os.environ["AEGISX_NATIVE_PROVENANCE_HELPER"])
    proof.validate_helper(helper)
    output = Path(os.environ["AEGISX_NATIVE_PROVENANCE_PRESSURE_REPORT"])
    validator.check_output(output)

    async def run(provenance, *, pressure):
        source = await RealtimeProcessSource.launch(
            helper,
            ring_bytes=1024 * 1024,
            heartbeat_seconds=1,
            provenance_requested=provenance,
        )
        child = None
        stopped = False
        task = None
        targets = set()
        matched = set()
        elapsed = None
        last_health = None
        complete_health = 0
        amount = 2500 if pressure else 128

        async def workload():
            nonlocal child, elapsed
            start = time.perf_counter()
            for _ in range(amount):
                child = await asyncio.create_subprocess_exec(
                    "/usr/bin/true",
                    env={},
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                targets.add(child.pid)
                assert await asyncio.wait_for(child.wait(), 3) == 0
            elapsed = time.perf_counter() - start

        try:
            async with asyncio.timeout(60):
                while True:
                    message = await asyncio.wait_for(source.receive(), 5)
                    if isinstance(message, LifecycleMessage):
                        if message.record.kind is KernelEventKind.EXEC:
                            # PID registration can race receive; retain every exec
                            # PID and intersect after the finite workload finishes.
                            matched.add(message.record.identity.tgid)
                            assert (message.record.exec_file_provenance is not None) is provenance
                    elif isinstance(message, HealthMessage):
                        last_health = message
                        if task is None:
                            assert proof.dropped_capabilities(source._process.pid)
                            if pressure:
                                # Stop only this owned, already-unprivileged helper.
                                # BPF keeps running; always resume it in finally.
                                os.kill(source._process.pid, signal.SIGSTOP)
                                stopped = True
                                await workload()
                                os.kill(source._process.pid, signal.SIGCONT)
                                stopped = False
                                task = asyncio.create_task(asyncio.sleep(0))
                            else:
                                task = asyncio.create_task(workload())
                        elif task.done():
                            await task
                            complete_health += 1
                            if complete_health >= 2:
                                break
                    else:
                        raise AssertionError("unexpected helper message under bounded load")
                    await source.acknowledge(message.sequence)
                await source.acknowledge(message.sequence)
                assert last_health is not None and elapsed is not None
                if pressure:
                    assert last_health.lost > 0, "loss must be visible, not reported healthy"
                else:
                    assert last_health.lost == 0
                    assert targets <= matched
                await source.stop()
                return {
                    "provenance": provenance,
                    "pressure": pressure,
                    "launched": amount,
                    "distinct_pids": len(targets),
                    "matched_exec_pids": len(targets & matched),
                    "workload_wall_seconds": elapsed,
                    "lost": last_health.lost,
                    "produced": last_health.produced,
                    "consumed": last_health.consumed,
                    "metadata_attempted": last_health.provenance.attempted if provenance else None,
                }
        finally:
            if stopped:
                os.kill(source._process.pid, signal.SIGCONT)
            if task is not None and not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            if child is not None and child.returncode is None:
                child.kill()
                await child.wait()
            await source.close()

    results = [
        await run(False, pressure=False),
        await run(True, pressure=False),
        await run(True, pressure=True),
    ]
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(
            {
                "helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
                "results": results,
                "limits": "one noisy VM sample per mode; no general throughput guarantee",
            },
            stream,
        )
