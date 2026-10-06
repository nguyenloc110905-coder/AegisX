import asyncio
import sqlite3
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from aegisx_agent.api_client import IngestionResult
from aegisx_agent.events import NormalizedEvent
from aegisx_agent.local_store import LocalTelemetryStore
from aegisx_agent.local_types import CoverageGapCategory, DeliveryState, RecoveryMode
from aegisx_agent.outbox import AsyncLocalTelemetryStore
from aegisx_agent.realtime.coordinator import ProcessTelemetryCoordinator, RealtimeMode
from aegisx_agent.realtime.normalization import ClockAnchor, kernel_event_uuid
from aegisx_agent.realtime.protocol import (
    HEADER,
    HelperMessageType,
    HelperProtocolError,
    encode_message,
)
from aegisx_agent.realtime.reconciliation import ProcessSnapshot
from aegisx_agent.realtime.source import RealtimeProcessSource
from aegisx_agent.realtime.types import KernelEventKind, KernelLifecycleRecord, ProcessIdentity
from aegisx_agent.runner import _deliver_batch

BOOT_ID = UUID("11111111-2222-3333-4444-555555555555")
FIRST_SESSION = UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
SECOND_SESSION = UUID("ffffffff-1111-2222-3333-444444444444")
ANCHOR = ClockAnchor(boottime_ns=0, utc=datetime(2026, 9, 28, tzinfo=UTC))
DEVICE_ID = "device-e2e"


def _packet(message_type: HelperMessageType, **payload: object) -> bytes:
    return encode_message(message_type, payload)


def _hello(session_id: UUID) -> bytes:
    return _packet(
        HelperMessageType.HELLO,
        boot_id=str(BOOT_ID),
        helper_version="integration-test",
        protocol_version=1,
        session_id=str(session_id),
        supported_hooks=[
            "sched_process_fork",
            "sched_process_exec",
            "sched_process_exit",
        ],
    )


def _lifecycle(session_id: UUID) -> bytes:
    return _packet(
        HelperMessageType.PROCESS_FORK,
        boot_id=str(BOOT_ID),
        comm="safe-test",
        event_boottime_ns=2_000,
        executable=None,
        exit_code=None,
        parent_tgid=1,
        pid=42,
        process_start_boottime_ns=1_000,
        sequence=1,
        session_id=str(session_id),
        signal=None,
        tgid=42,
        uid=1000,
    )


def _health(session_id: UUID) -> bytes:
    return _packet(
        HelperMessageType.HEALTH,
        boot_id=str(BOOT_ID),
        consumed=1,
        heartbeat_boottime_ns=3_000,
        last_lifecycle_sequence=1,
        lost=0,
        produced=1,
        ring_size=8 * 1024 * 1024,
        sequence=2,
        session_id=str(session_id),
    )


class ScriptedHelperTransport:
    def __init__(self, session_id: UUID, *, disconnect_after_health: bool) -> None:
        self._session_id = session_id
        self._incoming: asyncio.Queue[bytes | Exception] = asyncio.Queue()
        self._incoming.put_nowait(_hello(session_id))
        self._incoming.put_nowait(_lifecycle(session_id))
        self._incoming.put_nowait(_health(session_id))
        if disconnect_after_health:
            self._incoming.put_nowait(HelperProtocolError("scripted helper disconnected"))
        self.sent: list[bytes] = []
        self.closed = False

    async def receive_packet(self) -> bytes:
        item = await self._incoming.get()
        if isinstance(item, Exception):
            raise item
        return item

    async def send_packet(self, packet: bytes) -> None:
        self.sent.append(packet)
        _magic, _version, message_type, _length = HEADER.unpack_from(packet)
        if message_type == HelperMessageType.SHUTDOWN_REQUEST:
            self._incoming.put_nowait(
                _packet(
                    HelperMessageType.SHUTDOWN_ACK,
                    sequence=3,
                    session_id=str(self._session_id),
                )
            )

    async def close(self) -> None:
        self.closed = True

    def sent_types(self) -> list[HelperMessageType]:
        return [HelperMessageType(HEADER.unpack_from(packet)[2]) for packet in self.sent]


class DuplicateTelemetryClient:
    def __init__(self, expected_id: str) -> None:
        self.expected_id = expected_id
        self.delivered: list[NormalizedEvent] = []

    async def send_events(self, token: str, events: list[NormalizedEvent]) -> IngestionResult:
        assert token == "test-token"
        assert [event.id for event in events] == [self.expected_id]
        self.delivered.extend(events)
        return IngestionResult(accepted=0, duplicates=1)


async def _source(transport: ScriptedHelperTransport) -> RealtimeProcessSource:
    source = RealtimeProcessSource(transport)
    await source.start()
    return source


def _factory(
    transport: ScriptedHelperTransport,
) -> Callable[[], Coroutine[Any, Any, RealtimeProcessSource]]:
    async def create() -> RealtimeProcessSource:
        return await _source(transport)

    return create


async def _empty_snapshot() -> ProcessSnapshot:
    return ProcessSnapshot(processes=(), complete=True)


def _coordinator(
    transport: ScriptedHelperTransport,
    store: AsyncLocalTelemetryStore,
) -> ProcessTelemetryCoordinator:
    return ProcessTelemetryCoordinator(
        mode=RealtimeMode.AUTO,
        source_factory=_factory(transport),
        store=store,
        snapshot_provider=_empty_snapshot,
        external_device_id=DEVICE_ID,
        clock_anchor=ANCHOR,
        heartbeat_seconds=0.01,
        restart_max_seconds=300,
    )


async def _wait_until(predicate: Callable[[], bool]) -> None:
    async with asyncio.timeout(2):
        while not predicate():
            await asyncio.sleep(0.01)


def _gap_count(path: Path) -> int:
    with sqlite3.connect(path) as connection:
        row = connection.execute("SELECT COUNT(*) FROM coverage_gaps").fetchone()
    return int(row[0]) if row else 0


@pytest.mark.asyncio
async def test_fake_helper_journal_delivery_gap_and_restart_are_one_idempotent_pipeline(
    tmp_path: Path,
) -> None:
    journal_path = tmp_path / "outbox.sqlite3"
    store = await AsyncLocalTelemetryStore.open(journal_path, max_events=100)
    record = KernelLifecycleRecord(
        kind=KernelEventKind.FORK,
        identity=ProcessIdentity(
            boot_id=BOOT_ID,
            tgid=42,
            process_start_boottime_ns=1_000,
        ),
        event_boottime_ns=2_000,
        pid=42,
        parent_tgid=1,
        uid=1000,
        comm="safe-test",
    )
    expected_id = str(kernel_event_uuid(DEVICE_ID, record))

    first_transport = ScriptedHelperTransport(FIRST_SESSION, disconnect_after_health=True)
    first_stop = asyncio.Event()
    first_run = asyncio.create_task(_coordinator(first_transport, store).run(first_stop))
    await _wait_until(lambda: _gap_count(journal_path) == 1)
    first_stop.set()
    await asyncio.wait_for(first_run, timeout=1)

    [pending] = await store.peek(10)
    assert pending.id == expected_id
    assert pending.event_type == "process.started"
    assert pending.source == "process_ebpf"
    assert pending.timestamp == ANCHOR.project(2_000)
    assert pending.data == {
        "boot_id": str(BOOT_ID),
        "command_line": [],
        "executable": None,
        "kernel_event_time_ns": 2_000,
        "name": "safe-test",
        "pid": 42,
        "ppid": 1,
        "process_start_time_ns": 1_000,
        "started_at": ANCHOR.project(1_000).isoformat(),
        "uid": 1000,
        "user": None,
    }
    assert await store.delivery_state(expected_id) is DeliveryState.PENDING
    assert first_transport.sent_types()[:2] == [
        HelperMessageType.ACK,
        HelperMessageType.ACK,
    ]

    second_transport = ScriptedHelperTransport(SECOND_SESSION, disconnect_after_health=False)
    second_stop = asyncio.Event()
    second_run = asyncio.create_task(_coordinator(second_transport, store).run(second_stop))
    await _wait_until(lambda: len(second_transport.sent) >= 2)
    second_stop.set()
    await asyncio.wait_for(second_run, timeout=1)

    assert [event.id for event in await store.peek(10)] == [expected_id]
    client = DuplicateTelemetryClient(expected_id)
    assert await _deliver_batch(client, "test-token", store, await store.peek(10)) == (0, 1, 0)
    assert await store.delivery_state(expected_id) is DeliveryState.ACKED
    assert await store.peek(10) == []
    await store.close()

    persisted = LocalTelemetryStore(
        journal_path,
        max_events=100,
        max_payload_bytes=64 * 1024 * 1024,
    )
    try:
        status = persisted.data_status()
        assert status.event_count == 1
        assert status.pending_count == 0
        assert status.acknowledged_count == 1
        assert status.coverage_gap_count == 1
        [gap] = persisted.unreported_closed_gaps()
        assert gap.category is CoverageGapCategory.HELPER_PROTOCOL_ERROR
        assert gap.recovery_mode is RecoveryMode.REALTIME
        assert persisted.verify().valid is True
    finally:
        persisted.close()
