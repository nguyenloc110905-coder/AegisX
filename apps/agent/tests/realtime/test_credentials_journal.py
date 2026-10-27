import sqlite3
from pathlib import Path

import pytest

from aegisx_agent.coverage import CoverageReporter
from aegisx_agent.local_store import LocalStoreCapacityError
from aegisx_agent.local_types import CoverageGapCategory, DeliveryState, RecoveryMode
from aegisx_agent.outbox import AsyncLocalTelemetryStore
from aegisx_agent.realtime.protocol import decode_packet

from .test_coordinator import coordinator
from .test_credentials_coordinator import source
from .test_credentials_source import v2_packet


@pytest.mark.asyncio
async def test_real_journal_commit_precedes_ack_and_survives_reopen(tmp_path: Path) -> None:
    path = tmp_path / "journal.sqlite3"
    store = await AsyncLocalTelemetryStore.open(path, max_events=10)
    peer = source()
    target = coordinator(peer, store, None)
    original_ack = peer.acknowledge

    async def ack_after_disk_commit(sequence: int) -> None:
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as disk:
            count = disk.execute("SELECT COUNT(*) FROM local_events").fetchone()[0]
            assert count == 1, "helper ACK preceded durable SQLite commit"
        await original_ack(sequence)

    peer.acknowledge = ack_after_disk_commit
    item = decode_packet(v2_packet("credential_nonleader"), expected_version=2)
    await target._process_message(peer, item)
    expected = (await store.peek(10))[0]
    assert peer.acknowledged == [1]
    await store.close()
    store = await AsyncLocalTelemetryStore.open(path, max_events=10)
    try:
        assert (await store.peek(10))[0] == expected
        await store.enqueue_batch([expected])
        assert await store.count() == 1
        await store.quarantine([expected.id], "http_422")
        assert await store.peek(10) == []
        await store.enqueue_batch([expected])
        assert await store.delivery_state(expected.id) is DeliveryState.QUARANTINED
        assert await store.quarantine_count() == 1
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_full_journal_retains_pending_credential_without_ack(tmp_path: Path) -> None:
    store = await AsyncLocalTelemetryStore.open(tmp_path / "journal.sqlite3", max_events=1)
    peer = source()
    target = coordinator(peer, store, None)
    try:
        first = decode_packet(v2_packet("credential_nonleader"), expected_version=2)
        await target._process_message(peer, first)
        second = decode_packet(
            v2_packet("credential_nonleader", sequence=2, kernel_event_time_ns=401),
            expected_version=2,
        )
        with pytest.raises(LocalStoreCapacityError):
            await target._process_message(peer, second)
        assert peer.acknowledged == [1]
        assert await store.count() == 1
        assert target._pending_credential is not None
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_credential_gap_component_and_unknown_drop_count_are_durable(tmp_path: Path) -> None:
    store = await AsyncLocalTelemetryStore.open(tmp_path / "journal.sqlite3", max_events=10)
    try:
        await store.open_gap(CoverageGapCategory.CREDENTIAL_CAPTURE_FAILURE, None)
        await store.close_gap(
            CoverageGapCategory.CREDENTIAL_CAPTURE_FAILURE, RecoveryMode.UNAVAILABLE
        )
        await store.flush_coverage(CoverageReporter("dev-a"))
        event = (await store.peek(10))[0]
        assert event.data["component"] == "realtime_credentials"
        assert event.data["dropped_event_count"] is None
        assert event.data["recovery_mode"] == "unavailable"
    finally:
        await store.close()
