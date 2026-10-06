"""Safe deterministic diagnostic: no helper, sockets, files, or real processes.

Exit 1 means the current coordinator falsely declares a coverage failure for a
FORK queued during snapshot collection. Run with the agent development environment.
"""

import asyncio
import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps/agent/tests"))

from aegisx_agent.realtime.coordinator import (
    CoordinatorStatus,
    RealtimeState,
    _CoverageFailureError,
)
from aegisx_agent.realtime.reconciliation import ProcessSnapshot
from realtime.fakes import FakeSource, FakeStore
from realtime.test_coordinator import ANCHOR, coordinator, health, lifecycle
from realtime.test_reconciliation import process


async def main() -> int:
    source = FakeSource([])
    store = FakeStore()

    async def snapshot_during_fork() -> ProcessSnapshot:
        # The kernel process now exists. Its valid next-sequence FORK is queued
        # while the coordinator awaits the polling snapshot, not lost.
        queued = lifecycle(2)
        record = replace(
            queued.record,
            identity=replace(queued.record.identity, process_start_boottime_ns=3_500),
            event_boottime_ns=4_000,
        )
        source.messages.put_nowait(replace(queued, record=record))
        return ProcessSnapshot(
            processes=(process(42, ANCHOR.project(3_500).timestamp()),), complete=True
        )

    target = coordinator(source, store, snapshot_during_fork, reconciliation_heartbeats=1)
    target._realtime_reconciler.establish_baseline(ProcessSnapshot(processes=(), complete=True))
    target._status = CoordinatorStatus(RealtimeState.REALTIME_HEALTHY)
    try:
        await target._process_message(
            source, replace(health(1), produced=0, consumed=0, last_lifecycle_sequence=0)
        )
    except _CoverageFailureError as failure:
        if failure.category.value != "REALTIME_RECONCILIATION_MISMATCH":
            raise RuntimeError("Unexpected failure category") from failure
        if source.messages.qsize() != 1:
            raise RuntimeError("Fixture did not preserve the queued FORK") from failure
        await target._process_message(source, await source.receive())
        if len(store.events) != 1:
            raise RuntimeError("Queued FORK did not persist its Event") from failure
        print("REPRODUCED: valid FORK remained queued while snapshot comparison declared a gap")
        print("No lifecycle record was lost; processing the queued FORK journals the Event")
        return 1
    print("Race was not reproduced; review the coordinator ordering")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
