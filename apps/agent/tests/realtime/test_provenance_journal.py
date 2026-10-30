import json
import sqlite3
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from aegisx_agent.api_client import AegisXClient, TransientDeliveryError
from aegisx_agent.local_store import LocalStoreCapacityError, LocalStoreIntegrityError
from aegisx_agent.local_types import DeliveryState
from aegisx_agent.outbox import AsyncLocalTelemetryStore
from aegisx_agent.realtime.protocol import HelperMessageType, decode_packet
from aegisx_agent.runner import _deliver_batch
from aegisx_agent.runtime_status import publish_runtime_status

from .fakes import FakeSource
from .test_coordinator import coordinator
from .test_provenance import available
from .test_provenance_protocol import v3
from .test_provenance_source import packet


def peer() -> FakeSource:
    source = FakeSource([])
    source.hello = decode_packet(packet(HelperMessageType.HELLO, v3("hello")), expected_version=3)
    return source


def exec_message(**changes):
    return decode_packet(
        packet(HelperMessageType.PROCESS_EXEC, {**v3("exec"), **changes}), expected_version=3
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy_first", [False, True])
async def test_journal_rejects_changed_replay_without_overwriting_first_payload(
    tmp_path: Path, legacy_first: bool
) -> None:
    path = tmp_path / "journal.sqlite3"
    store = await AsyncLocalTelemetryStore.open(path, max_events=10)
    source = peer()
    target = coordinator(source, store, None)
    enriched = exec_message()
    original = replace(enriched, record=replace(enriched.record, exec_file_provenance=None))
    first, replay = (original, enriched) if legacy_first else (enriched, original)
    original_ack = source.acknowledge

    async def after_commit(sequence: int) -> None:
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as disk:
            assert disk.execute("SELECT COUNT(*) FROM local_events").fetchone()[0] == 1
        await original_ack(sequence)

    source.acknowledge = after_commit
    try:
        await target._process_message(source, first)
        expected = (await store.peek(10))[0]
        assert ("exec_file_provenance" in expected.data) is not legacy_first
        if not legacy_first:
            assert expected.data["exec_file_provenance"] == available()
        with pytest.raises(LocalStoreIntegrityError):
            await target._process_message(source, replace(replay, sequence=3))
        assert await store.count() == 1
        assert (await store.peek(10))[0] == expected
        assert source.acknowledged == [2]
        await store.close()
        store = await AsyncLocalTelemetryStore.open(path, max_events=10)
        assert (await store.peek(10))[0] == expected
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_repeated_exec_and_pid_reuse_have_distinct_durable_ids(tmp_path: Path) -> None:
    store = await AsyncLocalTelemetryStore.open(tmp_path / "journal.sqlite3", max_events=10)
    source = peer()
    target = coordinator(source, store, None)
    original = exec_message()
    try:
        await target._process_message(source, original)
        await target._process_message(
            source,
            replace(
                original,
                sequence=3,
                record=replace(
                    original.record, event_boottime_ns=original.record.event_boottime_ns + 1
                ),
            ),
        )
        await target._process_message(
            source,
            replace(
                original,
                sequence=4,
                record=replace(
                    original.record,
                    event_boottime_ns=original.record.event_boottime_ns + 3,
                    identity=replace(
                        original.record.identity,
                        process_start_boottime_ns=original.record.event_boottime_ns + 2,
                    ),
                ),
            ),
        )
        events = await store.peek(10)
        assert len({event.id for event in events}) == 3
        assert all(event.data["exec_file_provenance"] == available() for event in events)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_journal_failure_does_not_ack_exec_metadata(tmp_path: Path) -> None:
    store = await AsyncLocalTelemetryStore.open(tmp_path / "journal.sqlite3", max_events=1)
    source = peer()
    target = coordinator(source, store, None)
    try:
        await target._process_message(source, exec_message())
        with pytest.raises(LocalStoreCapacityError):
            await target._process_message(
                source, exec_message(sequence=3, event_boottime_ns=999999999999)
            )
        assert source.acknowledged == [2]
        assert (await store.peek(10))[0].data["exec_file_provenance"] == available()
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_health_exposes_independent_provenance_runtime_schema_3(tmp_path: Path) -> None:
    store = await AsyncLocalTelemetryStore.open(tmp_path / "journal.sqlite3", max_events=10)
    source = peer()
    target = coordinator(source, store, None)
    try:
        health = decode_packet(packet(HelperMessageType.HEALTH, v3("health")), expected_version=3)
        await target._process_message(source, health)
        assert target.status.provenance.available == 1
        path = tmp_path / "runtime.json"
        publish_runtime_status(path, target.status)
        payload = json.loads(path.read_text())
        assert payload["schema_version"] == 3
        assert payload["provenance"]["available"] == 1
        assert "inode" not in payload["provenance"]
        assert "credentials" not in payload
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_offline_retry_sends_exact_reopened_evidence_before_ack(tmp_path: Path) -> None:
    path = tmp_path / "journal.sqlite3"
    store = await AsyncLocalTelemetryStore.open(path, max_events=10)
    source = peer()
    target = coordinator(source, store, None)
    requests = []

    def respond(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/telemetry/events"
        requests.append(json.loads(request.content))
        return (
            httpx.Response(503)
            if len(requests) == 1
            else httpx.Response(202, json={"accepted": 1, "duplicates": 0})
        )

    client = AegisXClient("http://offline-test", transport=httpx.MockTransport(respond))
    try:
        await target._process_message(source, exec_message())
        expected = (await store.peek(10))[0]
        with pytest.raises(TransientDeliveryError):
            await _deliver_batch(client, "test-only-token", store, [expected])
        assert await store.delivery_state(expected.id) is DeliveryState.PENDING
        await store.close()
        store = await AsyncLocalTelemetryStore.open(path, max_events=10)
        assert await _deliver_batch(client, "test-only-token", store, await store.peek(10)) == (
            1,
            0,
            0,
        )
        assert await store.delivery_state(expected.id) is DeliveryState.ACKED
        assert requests == [{"events": [expected.model_dump(mode="json")]}] * 2
        assert requests[0]["events"][0]["data"]["exec_file_provenance"] == available()
        await store.enqueue_batch([expected])
        assert await store.delivery_state(expected.id) is DeliveryState.ACKED
    finally:
        await client.close()
        await store.close()
