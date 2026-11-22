import asyncio
import time
from collections.abc import Awaitable, Callable, Coroutine
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog

from aegisx_agent.api_client import (
    AegisXClient,
    TransientDeliveryError,
)
from aegisx_agent.collectors.base import Collector
from aegisx_agent.collectors.network import NetworkCollector
from aegisx_agent.collectors.process import ProcessCollector
from aegisx_agent.collectors.system import SystemCollector
from aegisx_agent.config import AgentSettings
from aegisx_agent.coverage import CoverageReporter
from aegisx_agent.credentials import load_credentials, save_credentials
from aegisx_agent.events import NormalizedEvent, normalize_observation
from aegisx_agent.identity import load_or_create_identity
from aegisx_agent.local_store import LocalStoreError
from aegisx_agent.outbox import AsyncLocalTelemetryStore
from aegisx_agent.realtime.coordinator import (
    ProcessTelemetryCoordinator,
    RealtimeMode,
    RealtimeSourceSession,
)
from aegisx_agent.realtime.install_state import (
    load_consent_receipt,
    load_credential_consent_receipt,
    resolve_credential_capture,
    resolve_provenance_capture,
    resolve_realtime_mode,
)
from aegisx_agent.realtime.normalization import ClockAnchor
from aegisx_agent.realtime.reconciliation import ProcessSnapshot
from aegisx_agent.realtime.source import RealtimeProcessSource
from aegisx_agent.runner import (
    RunResult,
    TelemetryClient,
    _acknowledge_command_observations,
    _deliver_batch,
    _device_profile,
    _flatten,
    collect_once,
)
from aegisx_agent.runtime_status import publish_runtime_status

logger = structlog.get_logger(__name__)

CaptureOperation = Callable[[], Awaitable[None]]
DeliveryOperation = Callable[[], Awaitable[RunResult]]
CoordinatorOperation = Callable[[asyncio.Event], Coroutine[Any, Any, None]]
RealtimeSourceFactory = Callable[[], Coroutine[Any, Any, RealtimeSourceSession]]


async def run_periodically(
    settings: AgentSettings,
    collect: Callable[[AgentSettings], Awaitable[RunResult]] = collect_once,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    max_cycles: int | None = None,
) -> None:
    backoff = settings.collection_interval_seconds
    cycles = 0
    while max_cycles is None or cycles < max_cycles:
        result = await collect(settings)
        cycles += 1
        logger.info("telemetry_cycle", **result.model_dump())
        if result.delivery_status == "deferred":
            backoff = min(settings.max_backoff_seconds, backoff * 2)
        else:
            backoff = settings.collection_interval_seconds
        if max_cycles is None or cycles < max_cycles:
            await sleep(backoff)


async def _capture_loop(
    settings: AgentSettings,
    capture: CaptureOperation,
    stop_event: asyncio.Event,
    sleep: Callable[[float], Awaitable[None]],
) -> None:
    while not stop_event.is_set():
        try:
            await capture()
        except LocalStoreError as error:
            logger.error(
                "telemetry_capture_degraded",
                failure_category=type(error).__name__,
                evidence_remained_local=False,
            )
        if not stop_event.is_set():
            await sleep(settings.collection_interval_seconds)


async def _delivery_loop(
    settings: AgentSettings,
    deliver: DeliveryOperation,
    stop_event: asyncio.Event,
    sleep: Callable[[float], Awaitable[None]],
    max_cycles: int | None,
) -> None:
    backoff = settings.collection_interval_seconds
    cycles = 0
    while not stop_event.is_set() and (max_cycles is None or cycles < max_cycles):
        result = await deliver()
        cycles += 1
        logger.info("telemetry_delivery_cycle", **result.model_dump())
        if result.delivery_status == "deferred":
            backoff = min(settings.max_backoff_seconds, backoff * 2)
        else:
            backoff = settings.collection_interval_seconds
        if max_cycles is None or cycles < max_cycles:
            await sleep(backoff)


async def run_service_loops(
    settings: AgentSettings,
    *,
    capture: CaptureOperation,
    deliver: DeliveryOperation,
    coordinator: CoordinatorOperation,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    max_delivery_cycles: int | None = None,
) -> None:
    if max_delivery_cycles is not None and max_delivery_cycles < 1:
        raise ValueError("max_delivery_cycles must be positive")
    stop_event = asyncio.Event()
    capture_task = asyncio.create_task(
        _capture_loop(settings, capture, stop_event, sleep),
        name="aegisx-capture",
    )
    delivery_task = asyncio.create_task(
        _delivery_loop(
            settings,
            deliver,
            stop_event,
            sleep,
            max_delivery_cycles,
        ),
        name="aegisx-delivery",
    )
    coordinator_task = asyncio.create_task(
        coordinator(stop_event),
        name="aegisx-realtime-process",
    )
    tasks = {capture_task, delivery_task, coordinator_task}
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            exception = task.exception()
            if exception is not None:
                raise exception
        if delivery_task not in done:
            raise RuntimeError("continuous service worker stopped unexpectedly")
    finally:
        stop_event.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def run_agent_service(
    settings: AgentSettings,
    *,
    client: TelemetryClient | None = None,
    realtime_source_factory: RealtimeSourceFactory | None = None,
    max_delivery_cycles: int | None = None,
) -> None:
    identity = load_or_create_identity(settings.state_directory / "identity.json")
    credentials_path = settings.state_directory / "credentials.json"
    credentials = load_credentials(credentials_path)
    outbox = await AsyncLocalTelemetryStore.open(
        settings.state_directory / "outbox.sqlite3",
        max_events=settings.max_outbox_events,
        max_payload_bytes=settings.local_telemetry_max_bytes,
    )
    owned_client = client is None
    resolved_client = client or AegisXClient(
        settings.api_url,
        timeout_seconds=settings.request_timeout_seconds,
    )
    receipt = load_consent_receipt(settings.state_directory / "realtime-consent.json")
    realtime_mode = resolve_realtime_mode(settings, receipt)
    credential_receipt = load_credential_consent_receipt(
        settings.state_directory / "credentials-consent.json"
    )
    credentials_enabled = resolve_credential_capture(settings, credential_receipt)
    provenance_enabled = resolve_provenance_capture(settings)
    if outbox.delivery_only:
        realtime_mode = RealtimeMode.OFF

    process_collector = ProcessCollector(
        max_processes=settings.max_processes,
        state_path=settings.state_directory / "process-state.json",
        emit_resource_usage=settings.emit_process_resource_usage,
        emit_command_line_observations=True,
    )
    polling_collectors: list[Collector] = [
        SystemCollector(),
        NetworkCollector(
            max_connections=settings.max_network_connections,
            state_path=settings.state_directory / "network-state.json",
            emit_observations=settings.emit_network_snapshot_observations,
        ),
    ]
    if realtime_mode is RealtimeMode.OFF:
        polling_collectors.append(process_collector)
    evicted_since_delivery = 0
    capture_degraded = outbox.delivery_only
    coverage_reporter = CoverageReporter(identity.external_id)

    async def capture() -> None:
        nonlocal capture_degraded, evicted_since_delivery
        if outbox.delivery_only:
            return

        def collect_events() -> list[NormalizedEvent]:
            return [
                normalize_observation(observation)
                for collector in polling_collectors
                for observation in _flatten(collector.collect())
            ]

        events = await asyncio.to_thread(collect_events)
        try:
            evicted_since_delivery += await outbox.enqueue_batch(events)
            await asyncio.to_thread(_acknowledge_command_observations, polling_collectors)
            await outbox.flush_coverage(coverage_reporter)
            capture_degraded = False
        except LocalStoreError:
            capture_degraded = True
            raise

    async def deliver() -> RunResult:
        nonlocal capture_degraded, credentials, evicted_since_delivery
        accepted = 0
        duplicates = 0
        quarantined = 0
        evicted = evicted_since_delivery
        evicted_since_delivery = 0
        try:
            if credentials is None:
                credentials = await resolved_client.register(_device_profile(identity.external_id))
                save_credentials(credentials_path, credentials)
            while batch := await outbox.peek(settings.batch_size):
                delivered = await _deliver_batch(
                    resolved_client,
                    credentials.token,
                    outbox,
                    batch,
                )
                accepted += delivered[0]
                duplicates += delivered[1]
                quarantined += delivered[2]
        except (httpx.TransportError, httpx.TimeoutException, TransientDeliveryError):
            return RunResult(
                accepted=accepted,
                duplicates=duplicates,
                queued=await outbox.count(),
                evicted=evicted,
                quarantined=quarantined,
                delivery_status="deferred",
                coverage_status="degraded" if capture_degraded else "complete",
            )
        except LocalStoreError:
            capture_degraded = True
            return RunResult(
                accepted=accepted,
                duplicates=duplicates,
                queued=0,
                evicted=evicted,
                quarantined=quarantined,
                delivery_status="deferred",
                coverage_status="degraded",
            )
        return RunResult(
            accepted=accepted,
            duplicates=duplicates,
            queued=await outbox.count(),
            evicted=evicted,
            quarantined=quarantined,
            delivery_status="delivered",
            coverage_status="degraded" if capture_degraded else "complete",
        )

    async def disabled_coordinator(stop_event: asyncio.Event) -> None:
        await stop_event.wait()

    async def snapshot_provider() -> ProcessSnapshot:
        return await asyncio.to_thread(process_collector.snapshot)

    async def pid_snapshot_provider(pid: int) -> ProcessSnapshot:
        # Exec-triggered immediate /proc read: closes the exec-transition race
        # that costs the snapshot path ~4-7% of reverse-shell recall. Only ever
        # called from the eBPF lifecycle branch on an EXEC record, so it is inert
        # on the polling fallback (which produces no lifecycle messages).
        return await asyncio.to_thread(process_collector.snapshot_pid, pid)

    if realtime_mode is RealtimeMode.OFF:
        coordinator_run: CoordinatorOperation = disabled_coordinator
    else:
        if realtime_source_factory is None:

            async def launch_source() -> RealtimeSourceSession:
                return await asyncio.wait_for(
                    RealtimeProcessSource.launch(
                        settings.ebpf_helper_path,
                        ring_bytes=settings.ebpf_ring_bytes,
                        heartbeat_seconds=settings.ebpf_heartbeat_seconds,
                        credentials=credentials_enabled,
                        provenance_requested=provenance_enabled,
                    ),
                    timeout=settings.ebpf_start_timeout_seconds,
                )

            realtime_source_factory = launch_source
        anchor = ClockAnchor(
            boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME),
            utc=datetime.now(UTC),
        )
        coordinator = ProcessTelemetryCoordinator(
            mode=realtime_mode,
            source_factory=realtime_source_factory,
            store=outbox,
            snapshot_provider=snapshot_provider,
            pid_snapshot_provider=pid_snapshot_provider,
            external_device_id=identity.external_id,
            clock_anchor=anchor,
            heartbeat_seconds=settings.ebpf_heartbeat_seconds,
            restart_max_seconds=settings.realtime_restart_max_seconds,
            command_line_state_path=settings.state_directory / "process-state-commands.json",
            max_command_observations=settings.max_processes,
        )
        coordinator_run = coordinator.run

    runtime_path = settings.state_directory / "agent-runtime.json"
    last_delivery = "unknown"

    async def observed_delivery() -> RunResult:
        nonlocal last_delivery
        result = await deliver()
        last_delivery = result.delivery_status
        return result

    async def runtime_heartbeat() -> None:
        while True:
            status = coordinator.status if realtime_mode is not RealtimeMode.OFF else None
            await asyncio.to_thread(
                publish_runtime_status, runtime_path, status, delivery=last_delivery
            )
            await asyncio.sleep(2)

    heartbeat_task = asyncio.create_task(runtime_heartbeat())
    try:
        await run_service_loops(
            settings,
            capture=capture,
            deliver=observed_delivery,
            coordinator=coordinator_run,
            max_delivery_cycles=max_delivery_cycles,
        )
    finally:
        heartbeat_task.cancel()
        await asyncio.gather(heartbeat_task, return_exceptions=True)
        await asyncio.to_thread(publish_runtime_status, runtime_path, None, stopped=True)
        await outbox.close()
        if owned_client and isinstance(resolved_client, AegisXClient):
            await resolved_client.close()


__all__ = ["run_agent_service", "run_periodically", "run_service_loops"]
