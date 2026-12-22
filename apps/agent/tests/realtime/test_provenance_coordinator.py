import asyncio
import json
from pathlib import Path

import pytest

from aegisx_agent.outbox import AsyncLocalTelemetryStore
from aegisx_agent.realtime.coordinator import RealtimeState
from aegisx_agent.realtime.protocol import HelperMessageType, HelperProtocolError, decode_packet
from aegisx_agent.realtime.reconciliation import ProcessSnapshot
from aegisx_agent.runtime_status import publish_runtime_status

from .fakes import FakeStore
from .test_coordinator import coordinator
from .test_provenance_journal import exec_message, peer
from .test_provenance_protocol import v3
from .test_provenance_source import packet


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["protocol", "disconnect", "journal"])
async def test_session_failure_failed_restarts_and_recovery_do_not_reuse_active_context(
    tmp_path: Path, monkeypatch, failure: str
) -> None:
    first, second = peer(), peer()
    first.messages.put_nowait(exec_message())
    if failure == "journal":
        first.messages.put_nowait(
            exec_message(sequence=3, event_boottime_ns=exec_message().record.event_boottime_ns + 1)
        )
    else:
        first.messages.put_nowait(
            HelperProtocolError("fixture protocol error")
            if failure == "protocol"
            else OSError("fixture disconnect")
        )
    payload = v3("health")
    payload.update(sequence=1, produced=0, consumed=0, last_lifecycle_sequence=0)
    payload["provenance"].update(attempted=0, available=0, unknown=0)
    second.messages.put_nowait(
        decode_packet(packet(HelperMessageType.HEALTH, payload), expected_version=3)
    )
    path = tmp_path / "journal.sqlite3"
    store = await AsyncLocalTelemetryStore.open(path, max_events=1 if failure == "journal" else 100)

    async def snapshots():
        return ProcessSnapshot((), True)

    target = coordinator(first, store, snapshots)
    stop = asyncio.Event()
    recovered = asyncio.Event()
    calls = fallbacks = 0
    original_fallback = target._run_fallback_until_retry
    monkeypatch.setattr(target._backoff, "next_delay", lambda: 0)

    async def factory():
        nonlocal calls
        calls += 1
        if calls == 1:
            return first
        assert target.status.provenance is None
        if calls < 4:
            raise OSError("fixture failed restart")
        return second

    async def fallback(event):
        nonlocal fallbacks
        await original_fallback(event)
        fallbacks += 1
        if failure != "disconnect":
            assert first.stopped
        assert target.status.state is RealtimeState.POLLING_FALLBACK
        assert target.status.provenance is None
        runtime = tmp_path / "runtime.json"
        publish_runtime_status(runtime, target.status)
        assert "provenance" not in json.loads(runtime.read_bytes())

    original_close_gaps = target._close_recovered_realtime_gaps

    async def recovered_gaps():
        await original_close_gaps()
        # ACK precedes asynchronous SQLite gap writes. Wake the observer only
        # once those finish; the coordinator sets HEALTHY without another await.
        recovered.set()

    monkeypatch.setattr(target, "_source_factory", factory)
    monkeypatch.setattr(target, "_run_fallback_until_retry", fallback)
    monkeypatch.setattr(target, "_close_recovered_realtime_gaps", recovered_gaps)
    running = asyncio.create_task(target.run(stop))
    signal = asyncio.create_task(recovered.wait())
    try:
        done, _ = await asyncio.wait(
            {running, signal}, timeout=2, return_when=asyncio.FIRST_COMPLETED
        )
        if running in done:
            await running  # Surface the actual regression, not a timeout symptom.
        assert signal in done
        assert target.status.state is RealtimeState.REALTIME_HEALTHY
        assert second.acknowledged == [1]
        assert calls == 4 and fallbacks == 3
        assert target.status.provenance.state == "active"
        assert target.status.provenance.attempted == 0  # Fresh helper, not old counters.
        assert first.acknowledged == [2]
        events = [row for row in await store.peek(100) if row.event_type == "process.exec_observed"]
        assert len(events) == 1
        original = events[0]
    finally:
        stop.set()
        signal.cancel()
        await asyncio.gather(signal, return_exceptions=True)
        await asyncio.gather(running, return_exceptions=True)
        await store.close()
    assert target.status.provenance is None
    reopened = await AsyncLocalTelemetryStore.open(path, max_events=100)
    try:
        assert original in await reopened.peek(100)
    finally:
        await reopened.close()


@pytest.mark.asyncio
async def test_startup_gap_failure_before_session_loop_clears_context(monkeypatch) -> None:
    source = peer()
    hello = v3("hello", credentials=True)
    hello["credentials"].update(state="unavailable", reason="unsupported")
    source.hello = decode_packet(packet(HelperMessageType.HELLO, hello), expected_version=3)
    store = FakeStore(fail_open_gap=True)

    async def snapshots():
        return ProcessSnapshot((), True)

    target = coordinator(source, store, snapshots)
    stop = asyncio.Event()

    async def fallback(event):
        assert source.stopped
        assert target.status.provenance is None
        event.set()

    monkeypatch.setattr(target, "_run_fallback_until_retry", fallback)
    await asyncio.wait_for(target.run(stop), 1)
    assert target.status.provenance is None


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True])
async def test_clean_shutdown_or_cancellation_cannot_leave_context_active(cancel) -> None:
    source = peer()
    entered = asyncio.Event()

    async def snapshots():
        entered.set()
        return ProcessSnapshot((), True)

    target = coordinator(source, FakeStore(), snapshots)
    stop = asyncio.Event()
    running = asyncio.create_task(target.run(stop))
    await asyncio.wait_for(entered.wait(), 1)
    assert target.status.provenance.state == "active"
    if cancel:
        running.cancel()
        with pytest.raises(asyncio.CancelledError):
            await running
    else:
        stop.set()
        await asyncio.wait_for(running, 1)
    assert source.stopped
    assert target.status.provenance is None
