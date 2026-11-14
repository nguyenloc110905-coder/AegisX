import pytest

from aegisx_agent.local_store import LocalStoreError
from aegisx_agent.realtime.reconciliation import PollingProcess, ProcessSnapshot

from .fakes import FakeSource, FakeStore
from .test_coordinator import coordinator


@pytest.mark.asyncio
async def test_existing_reconciliation_journals_command_argv_and_retries_after_failure() -> None:
    snapshot = ProcessSnapshot(
        (
            PollingProcess(
                42,
                1_700_000_000.0,
                1,
                "bash",
                "/usr/bin/bash",
                "student",
                ("bash", "-c", "sleep 1"),
                command_line_complete=True,
            ),
        ),
        complete=False,
    )

    async def provider() -> ProcessSnapshot:
        return snapshot

    store = FakeStore(fail_enqueue=True)
    target = coordinator(FakeSource([]), store, provider)
    with pytest.raises(LocalStoreError):
        await target._collect_reconciliation_snapshot()
    store.fail_enqueue = False
    await target._collect_reconciliation_snapshot()
    await target._collect_reconciliation_snapshot()
    assert len(store.events) == 1
    assert store.events[0].event_type == "process.command_line_observed"
    assert store.events[0].source == "process_snapshot"
    assert store.events[0].data["command_line_complete"] is True
    assert "boot_id" not in store.events[0].data
