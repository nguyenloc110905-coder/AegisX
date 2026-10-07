"""Safe deterministic diagnostic: no helper, sockets, files, or real processes.

Exit 1 means the coordinator falsely declares a coverage failure for a FORK
queued during snapshot collection. Exit 0 verifies durable capture and a healthy
post-snapshot fence. Run with the agent development environment.
"""

import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps/agent/tests"))

from dataclasses import replace

from aegisx_agent.realtime.coordinator import RealtimeState
from aegisx_agent.realtime.reconciliation import ProcessSnapshot
from realtime.fakes import FakeSource, FakeStore
from realtime.test_coordinator import coordinator, health, lifecycle
from realtime.test_reconciliation import process


async def main() -> int:
    source = FakeSource([health(1), health(2)])
    store = FakeStore()
    calls = 0
    scan_finished = asyncio.Event()

    async def snapshot_during_fork() -> ProcessSnapshot:
        nonlocal calls
        calls += 1
        if calls == 1:
            return ProcessSnapshot((), True)
        # The kernel process now exists. Its valid next-sequence FORK is queued
        # while the coordinator awaits the polling snapshot, not lost.
        source.messages.put_nowait(lifecycle(3))
        scan_finished.set()
        return ProcessSnapshot(
            processes=(process(42),), complete=True, polling_boot_time=1_700_000_000.0
        )

    target = coordinator(source, store, snapshot_during_fork, reconciliation_heartbeats=1)
    stop = asyncio.Event()
    running = asyncio.create_task(target.run(stop))
    try:
        await asyncio.wait_for(scan_finished.wait(), 1)
        await asyncio.sleep(0)
        source.messages.put_nowait(
            replace(health(4), heartbeat_boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME))
        )
        source.messages.put_nowait(
            replace(health(5), heartbeat_boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME))
        )
        async with asyncio.timeout(1):
            while 5 not in source.acknowledged and not store.opened_gaps:  # noqa: ASYNC110 -- bounded diagnostic
                await asyncio.sleep(0)
        if store.opened_gaps:
            print("REPRODUCED: queued FORK caused a false reconciliation gap")
            return 1
        if (
            len(store.events) != 1
            or target.status.state is not RealtimeState.REALTIME_HEALTHY
            or target._reconciliation_task is not None
        ):
            raise RuntimeError("Did not verify durable capture and healthy reconciliation")
        print("PASS: queued FORK persisted before reconciliation; no false coverage gap")
        return 0
    finally:
        stop.set()
        await asyncio.wait_for(running, 1)


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
