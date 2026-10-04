import asyncio
from datetime import UTC, datetime

import pytest

from aegisx_agent.api_client import DeviceProfile, IngestionResult
from aegisx_agent.config import AgentSettings
from aegisx_agent.credentials import AgentCredentials
from aegisx_agent.events import NormalizedEvent
from aegisx_agent.local_store import LocalStoreError
from aegisx_agent.outbox import Outbox
from aegisx_agent.runner import RunResult
from aegisx_agent.service import run_agent_service, run_periodically, run_service_loops


def result(status: str = "delivered", queued: int = 0) -> RunResult:
    return RunResult(
        accepted=0,
        duplicates=0,
        queued=queued,
        evicted=0,
        quarantined=0,
        delivery_status=status,
        coverage_status="complete",
    )


async def fast_sleep(_delay: float) -> None:
    await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_periodic_runner_backs_off_and_resets_after_recovery(tmp_path) -> None:
    results = iter(
        [
            RunResult(
                accepted=0,
                duplicates=0,
                queued=1,
                evicted=0,
                quarantined=0,
                delivery_status="deferred",
                coverage_status="complete",
            ),
            RunResult(
                accepted=0,
                duplicates=0,
                queued=2,
                evicted=0,
                quarantined=0,
                delivery_status="deferred",
                coverage_status="complete",
            ),
            RunResult(
                accepted=3,
                duplicates=0,
                queued=0,
                evicted=0,
                quarantined=0,
                delivery_status="delivered",
                coverage_status="complete",
            ),
        ]
    )
    delays: list[float] = []

    async def collect(settings: AgentSettings) -> RunResult:
        return next(results)

    async def sleep(delay: float) -> None:
        delays.append(delay)

    settings = AgentSettings(
        _env_file=None,
        state_directory=tmp_path,
        collection_interval_seconds=10,
        max_backoff_seconds=60,
    )

    await run_periodically(settings, collect=collect, sleep=sleep, max_cycles=3)

    assert delays == [20, 40]


@pytest.mark.asyncio
async def test_continuous_service_keeps_one_helper_session_across_delivery_cycles(
    tmp_path,
) -> None:
    settings = AgentSettings(_env_file=None, state_directory=tmp_path)
    sessions = 0
    captures = 0
    deliveries = 0

    async def coordinator(stop_event: asyncio.Event) -> None:
        nonlocal sessions
        sessions += 1
        await stop_event.wait()

    async def capture() -> None:
        nonlocal captures
        captures += 1

    async def deliver() -> RunResult:
        nonlocal deliveries
        deliveries += 1
        return result()

    await run_service_loops(
        settings,
        capture=capture,
        deliver=deliver,
        coordinator=coordinator,
        sleep=fast_sleep,
        max_delivery_cycles=3,
    )

    assert sessions == 1
    assert deliveries == 3
    assert captures >= 1


@pytest.mark.asyncio
async def test_slow_offline_delivery_does_not_pause_local_capture(tmp_path) -> None:
    settings = AgentSettings(_env_file=None, state_directory=tmp_path).model_copy(
        update={"collection_interval_seconds": 0.001}
    )
    release_delivery = asyncio.Event()
    capture_reached_three = asyncio.Event()
    captures = 0

    async def coordinator(stop_event: asyncio.Event) -> None:
        await stop_event.wait()

    async def capture() -> None:
        nonlocal captures
        captures += 1
        if captures >= 3:
            capture_reached_three.set()
            release_delivery.set()

    async def deliver() -> RunResult:
        await release_delivery.wait()
        return result("deferred", queued=captures)

    await asyncio.wait_for(
        run_service_loops(
            settings,
            capture=capture,
            deliver=deliver,
            coordinator=coordinator,
            max_delivery_cycles=1,
        ),
        timeout=1,
    )

    assert capture_reached_three.is_set()


@pytest.mark.asyncio
async def test_capture_storage_failure_is_degraded_without_stopping_delivery(tmp_path) -> None:
    settings = AgentSettings(_env_file=None, state_directory=tmp_path)
    captures = 0
    deliveries = 0

    async def coordinator(stop_event: asyncio.Event) -> None:
        await stop_event.wait()

    async def capture() -> None:
        nonlocal captures
        captures += 1
        raise LocalStoreError("unavailable")

    async def deliver() -> RunResult:
        nonlocal deliveries
        deliveries += 1
        return result()

    await run_service_loops(
        settings,
        capture=capture,
        deliver=deliver,
        coordinator=coordinator,
        sleep=fast_sleep,
        max_delivery_cycles=2,
    )

    assert captures >= 1
    assert deliveries == 2


@pytest.mark.asyncio
async def test_agent_service_flushes_preexisting_pending_events_in_sequence(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = NormalizedEvent(
        id="00000000-0000-0000-0000-000000000001",
        timestamp=datetime(2026, 9, 28, tzinfo=UTC),
        event_type="system.status",
        source="test",
        severity_hint="normal",
        data={"hostname": "test"},
        metadata={},
    )
    second = first.model_copy(update={"id": "00000000-0000-0000-0000-000000000002"})
    journal = Outbox(tmp_path / "outbox.sqlite3", max_events=100)
    journal.enqueue([first, second])
    journal.close()

    class EmptyCollector:
        def __init__(self, **_kwargs) -> None:
            pass

        def collect(self):
            return []

    class RecordingClient:
        def __init__(self) -> None:
            self.sent_ids: list[str] = []

        async def register(self, _profile: DeviceProfile) -> AgentCredentials:
            return AgentCredentials(device_id="device-id", token="test-token")

        async def send_events(self, token: str, events: list[NormalizedEvent]) -> IngestionResult:
            assert token == "test-token"
            self.sent_ids.extend(item.id for item in events)
            return IngestionResult(accepted=len(events), duplicates=0)

    monkeypatch.setattr("aegisx_agent.service.SystemCollector", EmptyCollector)
    monkeypatch.setattr("aegisx_agent.service.NetworkCollector", EmptyCollector)
    monkeypatch.setattr("aegisx_agent.service.ProcessCollector", EmptyCollector)
    client = RecordingClient()
    settings = AgentSettings(
        _env_file=None,
        state_directory=tmp_path,
        max_outbox_events=100,
    )

    await run_agent_service(settings, client=client, max_delivery_cycles=1)

    assert client.sent_ids[:2] == [first.id, second.id]
    reopened = Outbox(tmp_path / "outbox.sqlite3", max_events=100)
    assert reopened.count() == 0
    reopened.close()
