import asyncio
import time
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from uuid import UUID

import structlog

from aegisx_agent.command_line_observations import CommandLineObservationTracker
from aegisx_agent.events import NormalizedEvent, normalize_observation
from aegisx_agent.local_store import LocalStoreError
from aegisx_agent.local_types import CoverageGapCategory, RecoveryMode
from aegisx_agent.realtime.credentials import CredentialCoverageStatus, normalize_credential_record
from aegisx_agent.realtime.normalization import ClockAnchor, normalize_kernel_record
from aegisx_agent.realtime.protocol import (
    CredentialMessage,
    FatalMessage,
    HealthMessage,
    HelloMessage,
    HelperMessage,
    HelperProtocolError,
    LifecycleMessage,
    ShutdownAckMessage,
)
from aegisx_agent.realtime.provenance import ProvenanceCoverageStatus
from aegisx_agent.realtime.reconciliation import (
    PollingReconciler,
    ProcessSnapshot,
    RealtimeSnapshotReconciler,
)
from aegisx_agent.realtime.types import KernelEventKind, KernelLifecycleRecord

logger = structlog.get_logger(__name__)

CREDENTIAL_GAPS = {
    "unsupported": CoverageGapCategory.CREDENTIAL_UNSUPPORTED,
    "permission_denied": CoverageGapCategory.CREDENTIAL_PERMISSION_DENIED,
    "start_failure": CoverageGapCategory.CREDENTIAL_START_FAILURE,
    "capture_failure": CoverageGapCategory.CREDENTIAL_CAPTURE_FAILURE,
    "record_loss": CoverageGapCategory.CREDENTIAL_RECORD_LOSS,
}


class RealtimeMode(StrEnum):
    OFF = "off"
    AUTO = "auto"
    REQUIRED = "required"


class RealtimeState(StrEnum):
    DISABLED = "DISABLED"
    STARTING = "STARTING"
    REALTIME_HEALTHY = "REALTIME_HEALTHY"
    REALTIME_DEGRADED = "REALTIME_DEGRADED"
    POLLING_BASELINE = "POLLING_BASELINE"
    POLLING_FALLBACK = "POLLING_FALLBACK"
    STOPPING = "STOPPING"


class RealtimeRequiredError(RuntimeError):
    """Required realtime mode lost trustworthy coverage."""


@dataclass(frozen=True, slots=True)
class CoordinatorStatus:
    state: RealtimeState
    session_id: UUID | None = None
    last_sequence: int = 0
    produced: int = 0
    consumed: int = 0
    lost: int = 0
    credentials: CredentialCoverageStatus | None = None
    provenance: ProvenanceCoverageStatus | None = None


class RestartBackoff:
    def __init__(self, initial_seconds: float, maximum_seconds: float) -> None:
        if initial_seconds <= 0 or maximum_seconds < initial_seconds:
            raise ValueError("restart backoff bounds are invalid")
        self._initial = initial_seconds
        self._maximum = maximum_seconds
        self._next = initial_seconds

    def next_delay(self) -> float:
        delay = self._next
        self._next = min(self._maximum, delay * 2)
        return delay

    def reset(self) -> None:
        self._next = self._initial


class RealtimeSourceSession(Protocol):
    @property
    def hello(self) -> HelloMessage: ...

    async def receive(self) -> HelperMessage: ...

    async def acknowledge(self, sequence: int) -> None: ...

    async def stop(self) -> None: ...


@runtime_checkable
class DrainingSourceSession(Protocol):
    async def stop_draining(
        self, on_message: Callable[[HelperMessage], Awaitable[None]]
    ) -> None: ...


class CoordinatorStore(Protocol):
    async def enqueue_batch(self, events: list[NormalizedEvent]) -> int: ...

    async def open_gap(
        self, category: CoverageGapCategory, dropped_event_count: int | None
    ) -> int: ...

    async def close_gap(
        self, category: CoverageGapCategory, recovery_mode: RecoveryMode
    ) -> object: ...


class _CoverageFailureError(RuntimeError):
    def __init__(self, category: CoverageGapCategory, dropped_event_count: int | None) -> None:
        super().__init__(category.value)
        self.category = category
        self.dropped_event_count = dropped_event_count


class ProcessTelemetryCoordinator:
    def __init__(
        self,
        *,
        mode: RealtimeMode,
        source_factory: Callable[[], Coroutine[Any, Any, RealtimeSourceSession]],
        store: CoordinatorStore,
        snapshot_provider: Callable[[], Coroutine[Any, Any, ProcessSnapshot]],
        external_device_id: str,
        clock_anchor: ClockAnchor,
        heartbeat_seconds: float = 5,
        restart_max_seconds: float = 300,
        reconciliation_heartbeats: int = 6,
        shutdown_timeout_seconds: float = 5,
        command_line_state_path: Path | None = None,
        max_command_observations: int = 40,
        pid_snapshot_provider: (
            Callable[[int], Coroutine[Any, Any, ProcessSnapshot]] | None
        ) = None,
    ) -> None:
        if not external_device_id:
            raise ValueError("external_device_id must not be empty")
        if heartbeat_seconds <= 0:
            raise ValueError("heartbeat_seconds must be positive")
        if reconciliation_heartbeats < 1:
            raise ValueError("reconciliation_heartbeats must be positive")
        if shutdown_timeout_seconds <= 0:
            raise ValueError("shutdown_timeout_seconds must be positive")
        self._mode = mode
        self._source_factory = source_factory
        self._store = store
        self._snapshot_provider = snapshot_provider
        self._pid_snapshot_provider = pid_snapshot_provider
        self._external_device_id = external_device_id
        self._clock_anchor = clock_anchor
        self._heartbeat_seconds = heartbeat_seconds
        self._reconciliation_heartbeats = reconciliation_heartbeats
        self._shutdown_timeout_seconds = shutdown_timeout_seconds
        self._health_since_reconciliation = 0
        self._reconciliation_task: asyncio.Task[tuple[ProcessSnapshot, int]] | None = None
        self._reconciliation_deadline = 0.0
        self._reconciliation_required_produced: int | None = None
        self._durable_lifecycle_records = 0
        self._last_heartbeat_boottime_ns = 0
        self._backoff = RestartBackoff(5, restart_max_seconds)
        self._reconciler = PollingReconciler()
        self._realtime_reconciler = RealtimeSnapshotReconciler()
        self._status = CoordinatorStatus(RealtimeState.DISABLED)
        self._credential_status: CredentialCoverageStatus | None = None
        self._provenance_status: ProvenanceCoverageStatus | None = None
        self._credential_recovered = False
        self._pending_credential: NormalizedEvent | None = None
        self._command_tracker = CommandLineObservationTracker(
            state_path=command_line_state_path, max_events=max_command_observations
        )

    @property
    def status(self) -> CoordinatorStatus:
        return replace(
            self._status, credentials=self._credential_status, provenance=self._provenance_status
        )

    async def run(self, stop_event: asyncio.Event) -> None:
        if self._mode is RealtimeMode.OFF:
            self._status = CoordinatorStatus(RealtimeState.DISABLED)
            return
        source: RealtimeSourceSession | None = None
        try:
            while not stop_event.is_set():
                try:
                    await self._flush_pending_credential()
                    self._status = CoordinatorStatus(RealtimeState.STARTING)
                    source = await self._source_factory()
                    await self._run_session(source, stop_event)
                    if stop_event.is_set():
                        break
                    raise _CoverageFailureError(CoverageGapCategory.HELPER_DISCONNECTED, None)
                except asyncio.CancelledError:
                    raise
                except _CoverageFailureError as failure:
                    self._mark_degraded(
                        failure.category,
                        failure.dropped_event_count,
                        evidence_remained_local=True,
                    )
                    await self._safe_open_gap(failure.category, failure.dropped_event_count)
                    if source is not None:
                        await self._stop_source(source)
                        source = None
                    if self._mode is RealtimeMode.REQUIRED:
                        raise RealtimeRequiredError(failure.category.value) from failure
                    await self._run_fallback_until_retry(stop_event)
                except HelperProtocolError as error:
                    category = CoverageGapCategory.HELPER_PROTOCOL_ERROR
                    self._mark_degraded(category, None, evidence_remained_local=True)
                    await self._safe_open_gap(category, None)
                    if source is not None:
                        await self._stop_source(source)
                        source = None
                    if self._mode is RealtimeMode.REQUIRED:
                        raise RealtimeRequiredError(category.value) from error
                    await self._run_fallback_until_retry(stop_event)
                except LocalStoreError as error:
                    self._mark_degraded(
                        CoverageGapCategory.STORAGE_WRITE_FAILURE,
                        None,
                        evidence_remained_local=False,
                    )
                    await self._safe_open_gap(CoverageGapCategory.STORAGE_WRITE_FAILURE, None)
                    if source is not None:
                        await self._stop_source(source)
                        source = None
                    if self._mode is RealtimeMode.REQUIRED:
                        raise RealtimeRequiredError("local storage failed") from error
                    await self._run_fallback_until_retry(stop_event)
                except PermissionError as error:
                    self._mark_degraded(
                        CoverageGapCategory.REALTIME_PERMISSION_DENIED,
                        None,
                        evidence_remained_local=True,
                    )
                    await self._safe_open_gap(
                        CoverageGapCategory.REALTIME_PERMISSION_DENIED,
                        None,
                    )
                    if self._mode is RealtimeMode.REQUIRED:
                        raise RealtimeRequiredError("realtime permission denied") from error
                    await self._run_fallback_until_retry(stop_event)
                except OSError as error:
                    self._mark_degraded(
                        CoverageGapCategory.REALTIME_START_FAILURE,
                        None,
                        evidence_remained_local=True,
                    )
                    await self._safe_open_gap(
                        CoverageGapCategory.REALTIME_START_FAILURE,
                        None,
                    )
                    if self._mode is RealtimeMode.REQUIRED:
                        raise RealtimeRequiredError("realtime helper start failed") from error
                    await self._run_fallback_until_retry(stop_event)
                except ValueError as error:
                    self._mark_degraded(
                        CoverageGapCategory.REALTIME_START_FAILURE,
                        None,
                        evidence_remained_local=True,
                    )
                    await self._safe_open_gap(
                        CoverageGapCategory.REALTIME_START_FAILURE,
                        None,
                    )
                    if self._mode is RealtimeMode.REQUIRED:
                        raise RealtimeRequiredError("realtime helper start failed") from error
                    await self._run_fallback_until_retry(stop_event)
        finally:
            self._status = CoordinatorStatus(RealtimeState.STOPPING)
            if source is not None:
                await self._stop_source(source)
            if self._credential_status is not None:
                # End an explicit coordinator/service shutdown as unavailable,
                # not each failed helper attempt. Retry time belongs to the gap.
                try:
                    for category in CREDENTIAL_GAPS.values():
                        await self._store.close_gap(category, RecoveryMode.UNAVAILABLE)
                except LocalStoreError:
                    pass

    async def _run_session(
        self,
        source: RealtimeSourceSession,
        stop_event: asyncio.Event,
    ) -> None:
        # Evidence from a previous helper session must not excuse a missing start.
        self._realtime_reconciler = RealtimeSnapshotReconciler()
        self._durable_lifecycle_records = 0
        self._health_since_reconciliation = 0
        self._last_heartbeat_boottime_ns = 0
        self._credential_status = None
        provenance = source.hello.provenance
        self._provenance_status = (
            ProvenanceCoverageStatus(**provenance.model_dump(), attempted=0, available=0, unknown=0)
            if provenance is not None
            else None
        )
        self._credential_recovered = False
        startup = source.hello.credentials
        if startup is not None:
            await self._apply_credential_coverage(
                CredentialCoverageStatus(
                    state=startup.state,
                    reason=startup.reason,
                    produced=0,
                    consumed=0,
                    lost=0,
                    capture_errors=0,
                    last_credential_sequence=0,
                    ring_size=1024 * 1024,
                ),
                recover=False,
            )
        snapshot_task = asyncio.create_task(self._snapshot_provider())
        receive_task: asyncio.Task[HelperMessage] | None = None
        stop_task = asyncio.create_task(stop_event.wait())
        health_seen = False
        baseline_ready = False
        try:
            while not stop_event.is_set():
                if (
                    self._reconciliation_task is not None
                    and time.monotonic() >= self._reconciliation_deadline
                ):
                    logger.warning(
                        "realtime_reconciliation_timeout",
                        session_id=str(source.hello.session_id),
                        snapshot_completed=self._reconciliation_task.done(),
                        required_produced=self._reconciliation_required_produced,
                        produced=self._status.produced,
                        consumed=self._status.consumed,
                        durable_lifecycle_records=self._durable_lifecycle_records,
                        evidence_remained_local=True,
                    )
                    raise _CoverageFailureError(CoverageGapCategory.REALTIME_START_FAILURE, None)
                if receive_task is None:
                    receive_task = asyncio.create_task(source.receive())
                watched: set[asyncio.Task[object]] = {receive_task, stop_task}
                if not baseline_ready:
                    watched.add(snapshot_task)
                done, _ = await asyncio.wait(
                    watched,
                    timeout=self._heartbeat_seconds * 2,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    raise _CoverageFailureError(CoverageGapCategory.HELPER_DISCONNECTED, None)
                if stop_task in done:
                    return
                if snapshot_task in done:
                    snapshot = snapshot_task.result()
                    await self._journal_command_line_snapshot(snapshot)
                    if not snapshot.complete:
                        raise _CoverageFailureError(
                            CoverageGapCategory.REALTIME_START_FAILURE,
                            None,
                        )
                    self._reconciler.establish_baseline(snapshot)
                    self._realtime_reconciler.establish_baseline(snapshot)
                    baseline_ready = True
                if receive_task in done:
                    message = receive_task.result()
                    receive_task = None
                    health_seen = await self._process_message(source, message) or health_seen
                if baseline_ready and health_seen:
                    await self._close_recovered_realtime_gaps()
                    became_healthy = self._status.state is not RealtimeState.REALTIME_HEALTHY
                    self._status = CoordinatorStatus(
                        RealtimeState.REALTIME_HEALTHY,
                        session_id=source.hello.session_id,
                        last_sequence=self._status.last_sequence,
                        produced=self._status.produced,
                        consumed=self._status.consumed,
                        lost=self._status.lost,
                    )
                    if became_healthy:
                        logger.info(
                            "realtime_process_healthy",
                            state=self._status.state.value,
                            session_id=str(source.hello.session_id),
                            produced=self._status.produced,
                            consumed=self._status.consumed,
                            lost=self._status.lost,
                        )
                    self._backoff.reset()
        finally:
            # Coverage describes this live helper session, not historical evidence.
            # Clear it before awaited cleanup can publish another runtime heartbeat.
            self._provenance_status = None
            tasks = (receive_task, snapshot_task, stop_task, self._reconciliation_task)
            for task in tasks:
                if task is not None and not task.done():
                    task.cancel()
            await asyncio.gather(
                *(task for task in tasks if task is not None),
                return_exceptions=True,
            )
            self._reconciliation_task = None
            if (
                startup is not None
                and not stop_event.is_set()
                and self._credential_status is not None
                and self._credential_status.state == "active"
            ):
                # Keep the outage open across fallback, backoff and failed starts.
                # Counter values remain last observed, not invented loss totals.
                self._credential_status = self._credential_status.model_copy(
                    update={"state": "failed", "reason": "capture_failure"}
                )
                self._credential_recovered = False
                await self._safe_open_gap(CoverageGapCategory.CREDENTIAL_CAPTURE_FAILURE, None)

    async def _collect_reconciliation_snapshot(self) -> tuple[ProcessSnapshot, int]:
        snapshot = await self._snapshot_provider()
        await self._journal_command_line_snapshot(snapshot)
        return snapshot, time.clock_gettime_ns(time.CLOCK_BOOTTIME)

    async def _journal_command_line_snapshot(self, snapshot: ProcessSnapshot) -> None:
        observations = self._command_tracker.observe(snapshot)
        if observations:
            await self._store.enqueue_batch([normalize_observation(item) for item in observations])
            self._command_tracker.acknowledge(observations)

    async def _exec_triggered_capture(self, record: KernelLifecycleRecord) -> None:
        """Read /proc for a pid the instant an eBPF exec event names it.

        Closes the exec-transition race: a short-lived child finalizes argv the
        moment it execs, so the next periodic poll can observe an intermediate
        state that misses a rule. Reading /proc immediately, through the same
        command-line tracker, yields the same process.command_line_observed
        evidence the poll would have produced — without waiting for it. The
        provider is opt-in (default off, so behaviour is unchanged until a
        runner passes it); any capture error is swallowed so it can never break
        the durable lifecycle flow that already acknowledged this record.
        """
        provider = self._pid_snapshot_provider
        if provider is None or record.kind is not KernelEventKind.EXEC:
            return
        try:
            snapshot = await provider(record.identity.tgid)
            await self._journal_command_line_snapshot(snapshot)
        except Exception:
            # Capture is best-effort; the lifecycle record is already durable and
            # acknowledged, so a /proc read failure must never break the flow.
            logger.warning(
                "exec_triggered_capture_failed",
                tgid=record.identity.tgid,
                evidence_remained_local=True,
            )

    async def _process_message(
        self,
        source: RealtimeSourceSession,
        message: HelperMessage,
    ) -> bool:
        if isinstance(message, CredentialMessage):
            if (
                source.hello.credentials is None
                or source.hello.credentials.state != "active"
                or (
                    self._credential_status is not None
                    and self._credential_status.state != "active"
                )
            ):
                raise HelperProtocolError("credential evidence outside active coverage")
            if self._pending_credential is not None:
                raise LocalStoreError("previous credential evidence is not committed")
            self._pending_credential = normalize_credential_record(
                self._external_device_id, message.record, self._clock_anchor
            )
            await self._flush_pending_credential()
            await source.acknowledge(message.sequence)
            self._status = replace(
                self._status, session_id=source.hello.session_id, last_sequence=message.sequence
            )
            return False
        if isinstance(message, LifecycleMessage):
            await self._store.enqueue_batch(
                [
                    normalize_kernel_record(
                        self._external_device_id,
                        message.record,
                        self._clock_anchor,
                    )
                ]
            )
            self._durable_lifecycle_records += 1
            required = self._reconciliation_required_produced
            if (
                self._reconciliation_task is not None
                and required is not None
                and self._durable_lifecycle_records <= required
                and time.monotonic() < self._reconciliation_deadline
            ):
                # HEALTH is in-band and can trail records being durably written.
                # Allow progress only through the already frozen finite prefix;
                # later traffic cannot keep a missing drained HEALTH alive.
                # A stalled write, scan or prefix still has the existing budget.
                self._reconciliation_deadline = time.monotonic() + self._heartbeat_seconds * 4
            self._realtime_reconciler.note_record(message.record)
            await source.acknowledge(message.sequence)
            self._status = CoordinatorStatus(
                self._status.state,
                session_id=source.hello.session_id,
                last_sequence=message.sequence,
                produced=self._status.produced,
                consumed=self._status.consumed,
                lost=self._status.lost,
            )
            await self._exec_triggered_capture(message.record)
            return False
        if isinstance(message, HealthMessage):
            if source.hello.provenance is not None:
                if message.provenance is None:
                    raise HelperProtocolError("v3 health is missing provenance coverage")
                self._provenance_status = message.provenance
            if self._pending_credential is not None:
                raise LocalStoreError("health cannot overtake uncommitted credential evidence")
            if source.hello.protocol_version == 2 and message.credentials is None:
                raise HelperProtocolError("v2 health is missing credential coverage")
            if message.credentials is not None:
                await self._apply_credential_coverage(message.credentials)
            was_healthy = self._status.state is RealtimeState.REALTIME_HEALTHY
            previous_heartbeat_boottime_ns = self._last_heartbeat_boottime_ns
            if message.boot_id != source.hello.boot_id:
                raise HelperProtocolError("helper boot id changed")
            if message.lost > self._status.lost:
                raise _CoverageFailureError(
                    CoverageGapCategory.RING_BUFFER_LOSS,
                    message.lost - self._status.lost,
                )
            await source.acknowledge(message.sequence)
            self._last_heartbeat_boottime_ns = message.heartbeat_boottime_ns
            self._status = CoordinatorStatus(
                self._status.state,
                session_id=source.hello.session_id,
                last_sequence=message.sequence,
                produced=message.produced,
                consumed=message.consumed,
                lost=message.lost,
            )
            if was_healthy:
                pending = self._reconciliation_task
                if pending is not None and pending.done():
                    snapshot, finished_boottime_ns = pending.result()
                    # Counters are sampled before HEALTH's timestamp. Wait until
                    # a *previous* HEALTH proves the scan finished before the
                    # current counter sample, then freeze that produced watermark.
                    # Never require global quiescence: newer records may arrive
                    # continuously while this finite prefix is being consumed.
                    if (
                        self._reconciliation_required_produced is None
                        and previous_heartbeat_boottime_ns >= finished_boottime_ns
                    ):
                        self._reconciliation_required_produced = message.produced
                    required = self._reconciliation_required_produced
                    if required is not None and message.consumed >= required:
                        self._reconciliation_task = None
                        mismatches = self._realtime_reconciler.reconcile(snapshot)
                        if mismatches:
                            logger.warning(
                                "realtime_reconciliation_mismatch",
                                session_id=str(source.hello.session_id),
                                unknown_process_count=mismatches,
                                health_sequence=message.sequence,
                                snapshot_finished_boottime_ns=finished_boottime_ns,
                                heartbeat_boottime_ns=message.heartbeat_boottime_ns,
                                produced=message.produced,
                                consumed=message.consumed,
                                required_produced=required,
                                evidence_remained_local=True,
                            )
                            raise _CoverageFailureError(
                                CoverageGapCategory.REALTIME_RECONCILIATION_MISMATCH,
                                None,
                            )
                        logger.info(
                            "realtime_reconciliation_completed",
                            session_id=str(source.hello.session_id),
                            snapshot_complete=snapshot.complete,
                            health_sequence=message.sequence,
                            required_produced=required,
                            consumed=message.consumed,
                        )
                elif pending is None:
                    self._health_since_reconciliation += 1
                    if self._health_since_reconciliation >= self._reconciliation_heartbeats:
                        self._health_since_reconciliation = 0
                        self._reconciliation_required_produced = None
                        self._reconciliation_deadline = (
                            time.monotonic() + self._heartbeat_seconds * 4
                        )
                        self._reconciliation_task = asyncio.create_task(
                            self._collect_reconciliation_snapshot()
                        )
            return True
        if isinstance(message, FatalMessage):
            category = {
                "PERMISSION_DENIED": CoverageGapCategory.REALTIME_PERMISSION_DENIED,
                "UNSUPPORTED": CoverageGapCategory.REALTIME_UNSUPPORTED,
            }.get(message.category, CoverageGapCategory.REALTIME_START_FAILURE)
            raise _CoverageFailureError(category, None)
        if isinstance(message, ShutdownAckMessage):
            return False
        raise HelperProtocolError("unexpected helper message")

    async def _flush_pending_credential(self) -> None:
        pending = self._pending_credential
        if pending is not None:
            await self._store.enqueue_batch([pending])
            self._pending_credential = None

    async def _apply_credential_coverage(
        self, status: CredentialCoverageStatus, *, recover: bool = True
    ) -> None:
        previous = self._credential_status
        if status.state == "active":
            if recover and not self._credential_recovered:
                for category in CREDENTIAL_GAPS.values():
                    await self._store.close_gap(category, RecoveryMode.REALTIME)
                self._credential_recovered = True
        else:
            if status.reason is None:
                raise HelperProtocolError("credential failure has no reason")
            changed = (
                previous is None
                or previous.state != status.state
                or previous.reason != status.reason
            )
            lost_delta = status.lost - (previous.lost if previous else 0)
            if changed or (status.reason == "record_loss" and lost_delta > 0):
                # Capture errors are observations, not exact missing transition counts.
                dropped = lost_delta if status.reason == "record_loss" else None
                await self._store.open_gap(CREDENTIAL_GAPS[status.reason], dropped)
            self._credential_recovered = False
        self._credential_status = status

    async def _run_fallback_until_retry(self, stop_event: asyncio.Event) -> None:
        self._status = CoordinatorStatus(RealtimeState.POLLING_BASELINE)
        snapshot = await self._snapshot_provider()
        await self._journal_command_line_snapshot(snapshot)
        if snapshot.complete:
            self._reconciler.establish_baseline(snapshot)
        self._status = CoordinatorStatus(RealtimeState.POLLING_FALLBACK)
        delay = self._backoff.next_delay()
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=delay)
            return
        except TimeoutError:
            pass
        snapshot = await self._snapshot_provider()
        await self._journal_command_line_snapshot(snapshot)
        events = [normalize_observation(item) for item in self._reconciler.observe(snapshot)]
        if events:
            await self._store.enqueue_batch(events)

    async def _safe_open_gap(
        self,
        category: CoverageGapCategory,
        dropped_event_count: int | None,
    ) -> None:
        try:
            await self._store.open_gap(category, dropped_event_count)
        except LocalStoreError:
            # The local store already records its own bounded recovery sidecar when
            # SQLite is unavailable. A second write failure must not prevent polling
            # fallback or bounded shutdown.
            return

    async def _close_recovered_realtime_gaps(self) -> None:
        for category in (
            CoverageGapCategory.RING_BUFFER_LOSS,
            CoverageGapCategory.HELPER_DISCONNECTED,
            CoverageGapCategory.HELPER_PROTOCOL_ERROR,
            CoverageGapCategory.REALTIME_UNSUPPORTED,
            CoverageGapCategory.REALTIME_PERMISSION_DENIED,
            CoverageGapCategory.REALTIME_START_FAILURE,
            CoverageGapCategory.REALTIME_RECONCILIATION_MISMATCH,
        ):
            await self._store.close_gap(category, RecoveryMode.REALTIME)

    async def _stop_source(self, source: RealtimeSourceSession) -> None:
        # Startup can fail before _run_session enters its cleanup block.
        self._provenance_status = None
        self._status = replace(self._status, state=RealtimeState.STOPPING)

        async def persist_pending(message: HelperMessage) -> None:
            # Use the same commit-before-ACK path; STOPPING prevents starting a
            # new reconciliation task or advertising live provenance coverage.
            await self._process_message(source, message)

        try:
            stopping = (
                source.stop_draining(persist_pending)
                if isinstance(source, DrainingSourceSession)
                else source.stop()
            )
            await asyncio.wait_for(stopping, timeout=self._shutdown_timeout_seconds)
        except TimeoutError:
            logger.warning(
                "realtime_process_shutdown_timeout",
                failure_category="HELPER_SHUTDOWN_TIMEOUT",
                evidence_remained_local=True,
            )
            return
        except (OSError, HelperProtocolError) as error:
            logger.warning(
                "realtime_process_shutdown_failed",
                failure_category=type(error).__name__,
                evidence_remained_local=True,
            )
        except _CoverageFailureError as failure:
            await self._safe_open_gap(failure.category, failure.dropped_event_count)
        except LocalStoreError:
            await self._safe_open_gap(CoverageGapCategory.STORAGE_WRITE_FAILURE, None)
        finally:
            self._provenance_status = None

    def _mark_degraded(
        self,
        category: CoverageGapCategory,
        dropped_event_count: int | None,
        *,
        evidence_remained_local: bool,
    ) -> None:
        previous = self._status
        self._status = CoordinatorStatus(
            RealtimeState.REALTIME_DEGRADED,
            session_id=previous.session_id,
            last_sequence=previous.last_sequence,
            produced=previous.produced,
            consumed=previous.consumed,
            lost=previous.lost,
        )
        logger.warning(
            "realtime_process_degraded",
            state=RealtimeState.REALTIME_DEGRADED.value,
            session_id=None if self._status.session_id is None else str(self._status.session_id),
            failure_category=category.value,
            dropped_event_count=dropped_event_count,
            evidence_remained_local=evidence_remained_local,
        )


__all__ = [
    "CoordinatorStatus",
    "ProcessTelemetryCoordinator",
    "RealtimeMode",
    "RealtimeRequiredError",
    "RealtimeState",
    "RestartBackoff",
]
