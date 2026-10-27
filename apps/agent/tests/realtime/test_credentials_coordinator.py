import asyncio

import pytest

from aegisx_agent.local_store import LocalStoreError
from aegisx_agent.realtime.coordinator import RealtimeState
from aegisx_agent.realtime.protocol import decode_packet
from aegisx_agent.realtime.reconciliation import ProcessSnapshot

from .fakes import BlockingStore, FakeSource, FakeStore
from .test_coordinator import coordinator, lifecycle
from .test_credentials_source import v2_packet


def source() -> FakeSource:
    value = FakeSource([])
    value.hello = decode_packet(v2_packet("hello_credentials_active"), expected_version=2)
    return value


@pytest.mark.asyncio
async def test_run_loop_retries_pending_before_opening_new_helper(monkeypatch) -> None:
    peer, store = source(), FakeStore(fail_enqueue=True)
    peer.messages.put_nowait(decode_packet(v2_packet("credential_nonleader"), expected_version=2))
    peer.messages.put_nowait(
        decode_packet(
            v2_packet("health_components_separate", produced=0, consumed=0), expected_version=2
        )
    )

    async def snapshots():
        return ProcessSnapshot((), True)

    target = coordinator(peer, store, snapshots)
    stop = asyncio.Event()
    restarted = asyncio.Event()
    calls = 0

    async def factory():
        nonlocal calls
        calls += 1
        if calls == 1:
            return peer
        assert len(store.events) == 1
        assert target._pending_credential is None
        restarted.set()
        stop.set()
        return source()

    async def recover(_stop):
        assert peer.acknowledged == []
        assert peer.stopped
        assert target._pending_credential is not None
        assert store.events == []
        store.fail_enqueue = False

    monkeypatch.setattr(target, "_source_factory", factory)
    monkeypatch.setattr(target, "_run_fallback_until_retry", recover)
    running = asyncio.create_task(target.run(stop))
    try:
        await asyncio.wait_for(restarted.wait(), 1)
        await asyncio.wait_for(running, 1)
        assert peer.acknowledged == []
        assert peer.messages.qsize() == 1  # HEALTH was never consumed or acknowledged.
        assert store.events[0].event_type == "process.credentials_changed"
    finally:
        stop.set()
        await asyncio.gather(running, return_exceptions=True)


@pytest.mark.asyncio
async def test_interleaved_ack_waits_for_durable_store() -> None:
    peer = source()
    store = BlockingStore()
    target = coordinator(peer, store, None)
    item = decode_packet(v2_packet("credential_nonleader"), expected_version=2)
    writing = asyncio.create_task(target._process_message(peer, item))
    try:
        await asyncio.wait_for(store.write_started.wait(), 1)
        assert peer.acknowledged == []
        store.release_write.set()
        await writing
        assert peer.acknowledged == [1]
        assert store.events[0].event_type == "process.credentials_changed"
        # A HEALTH ACK cannot overtake this awaited write on the actual run loop.
        await target._process_message(
            peer,
            decode_packet(
                v2_packet("health_components_separate", produced=0, consumed=0), expected_version=2
            ),
        )
        assert peer.acknowledged == [1, 2]
    finally:
        store.release_write.set()
        await asyncio.gather(writing, return_exceptions=True)


@pytest.mark.asyncio
async def test_failed_credential_write_does_not_ack_evidence() -> None:
    peer, store = source(), FakeStore(fail_enqueue=True)
    target = coordinator(peer, store, None)
    with pytest.raises(LocalStoreError):
        await target._process_message(
            peer, decode_packet(v2_packet("credential_nonleader"), expected_version=2)
        )
    assert peer.acknowledged == []
    store.fail_enqueue = False
    await target._flush_pending_credential()
    assert len(store.events) == 1
    assert store.events[0].event_type == "process.credentials_changed"
    assert peer.acknowledged == []  # A closed old session must not get a fabricated ACK.


@pytest.mark.asyncio
async def test_nonleader_credential_event_does_not_create_process(monkeypatch) -> None:
    peer, store = source(), FakeStore()
    target = coordinator(peer, store, None)

    def forbidden(*args, **kwargs):
        raise AssertionError("credential must not mutate lifecycle membership")

    monkeypatch.setattr(target._realtime_reconciler, "note_record", forbidden)
    await target._process_message(
        peer, decode_packet(v2_packet("credential_nonleader"), expected_version=2)
    )
    assert [event.event_type for event in store.events] == ["process.credentials_changed"]


@pytest.mark.asyncio
async def test_credential_loss_leaves_lifecycle_healthy() -> None:
    peer, store = source(), FakeStore()
    target = coordinator(peer, store, None)
    await target._process_message(peer, lifecycle())
    await target._process_message(
        peer, decode_packet(v2_packet("credential_nonleader", sequence=2), expected_version=2)
    )
    item = decode_packet(
        v2_packet(
            "health_credential_capture_failure", produced=1, consumed=1, last_lifecycle_sequence=1
        ),
        expected_version=2,
    )
    await target._process_message(peer, item)
    assert target.status.lost == 0
    assert target.status.state is not RealtimeState.REALTIME_DEGRADED
    assert target.status.credentials.state == "failed"
    assert store.opened_gaps[0][0].value == "CREDENTIAL_CAPTURE_FAILURE"
    assert store.opened_gaps[0][1] is None
    assert peer.acknowledged == [1, 2, 3]
