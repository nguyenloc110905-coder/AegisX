"""Shutdown must preserve queued evidence, never acknowledge an unsuccessful write."""
import json
from pathlib import Path
import pytest
from aegisx_agent.outbox import AsyncLocalTelemetryStore
from aegisx_agent.realtime.normalization import ClockAnchor, normalize_kernel_record
from aegisx_agent.realtime.protocol import HelperMessageType, LifecycleMessage, encode_message
from aegisx_agent.realtime.source import RealtimeProcessSource
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]


class Transport:
    def __init__(self, packets):
        self.packets, self.sent, self.closed = list(packets), [], False

    async def receive_packet(self):
        return self.packets.pop(0)

    async def send_packet(self, packet):
        self.sent.append(packet)

    async def close(self):
        self.closed = True


def fixture(lost=0):
    vectors = {item['name']: item for item in json.loads((ROOT / 'components/ebpf-helper/protocol/golden-v1.json').read_text())['vectors']}
    health = dict(vectors['health']['payload'], sequence=2, last_lifecycle_sequence=1, produced=1, consumed=1, lost=lost)
    shutdown = dict(vectors['shutdown_ack']['payload'], sequence=3)
    transport = Transport([bytes.fromhex(vectors['hello']['packet_hex']),
                           bytes.fromhex(vectors['fork']['packet_hex']),
                           encode_message(HelperMessageType.HEALTH, health),
                           encode_message(HelperMessageType.SHUTDOWN_ACK, shutdown)])
    return transport, vectors


@pytest.mark.asyncio
async def test_shutdown_drain_commits_real_sqlite_before_success(tmp_path):
    transport, vectors = fixture()
    source = RealtimeProcessSource(transport)
    await source.start()
    store = await AsyncLocalTelemetryStore.open(tmp_path / 'shutdown.sqlite3', max_events=100)
    anchor = ClockAnchor(0, datetime(2026, 12, 24, tzinfo=timezone.utc))
    observed = []

    async def persist(message):
        if isinstance(message, LifecycleMessage):
            event = normalize_kernel_record('shutdown-regression', message.record, anchor)
            await store.enqueue_batch([event])
            assert event.id in {item.id for item in await store.peek(100)}
        observed.append(message.sequence)
        await source.acknowledge(message.sequence)

    try:
        await source.stop_draining(persist)
        assert observed == [1, 2]
        assert await store.count() == 1
        assert transport.closed
        # Helper exits after its explicit shutdown ACK; no ACK of unwritten data.
        assert transport.sent == [bytes.fromhex(vectors['shutdown_request']['packet_hex'])]
    finally:
        await source.close()
        await store.close()


@pytest.mark.asyncio
async def test_shutdown_drain_write_failure_is_not_success_or_data_ack():
    transport, vectors = fixture()
    source = RealtimeProcessSource(transport)
    await source.start()

    async def unavailable(message):
        raise OSError('controlled journal unavailable')

    with pytest.raises(OSError, match='journal unavailable'):
        await source.stop_draining(unavailable)
    assert transport.closed
    assert transport.sent == [bytes.fromhex(vectors['shutdown_request']['packet_hex'])]


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', ['none', 'loss', 'storage'])
async def test_coordinator_shutdown_commits_tail_and_records_failure(tmp_path, failure):
    from aegisx_agent.local_store import LocalStoreError
    from aegisx_agent.local_types import CoverageGapCategory
    from aegisx_agent.realtime.coordinator import ProcessTelemetryCoordinator, RealtimeMode, RealtimeState
    from aegisx_agent.realtime.reconciliation import ProcessSnapshot

    transport, vectors = fixture(lost=1 if failure == 'loss' else 0)
    source = RealtimeProcessSource(transport)
    await source.start()
    database = await AsyncLocalTelemetryStore.open(tmp_path / 'coordinator.sqlite3', max_events=100)
    gaps = []

    class Store:
        async def enqueue_batch(self, events):
            if failure == 'storage':
                raise LocalStoreError('controlled commit failure')
            return await database.enqueue_batch(events)

        async def open_gap(self, category, dropped_event_count):
            gaps.append((category, dropped_event_count))
            return await database.open_gap(category, dropped_event_count)

        async def close_gap(self, category, recovery_mode):
            return await database.close_gap(category, recovery_mode)

    async def factory():
        return source

    async def snapshot():
        return ProcessSnapshot((), True)

    coordinator = ProcessTelemetryCoordinator(mode=RealtimeMode.REQUIRED, source_factory=factory,
        store=Store(), snapshot_provider=snapshot, external_device_id='shutdown-coordinator',
        clock_anchor=ClockAnchor(0, datetime(2026, 12, 24, tzinfo=timezone.utc)))
    try:
        await coordinator._stop_source(source)
        assert await database.count() == (0 if failure == 'storage' else 1)
        expected = {'none': [], 'loss': [(CoverageGapCategory.RING_BUFFER_LOSS, 1)],
                    'storage': [(CoverageGapCategory.STORAGE_WRITE_FAILURE, None)]}
        assert gaps == expected[failure]
        assert coordinator.status.state is RealtimeState.STOPPING
        assert coordinator.status.provenance is None
        assert coordinator._reconciliation_task is None
        assert transport.closed
        assert transport.sent == [bytes.fromhex(vectors['shutdown_request']['packet_hex'])]
    finally:
        await source.close()
        await database.close()
